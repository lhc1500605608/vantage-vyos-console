package containers

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"vantage/internal/model"
)

// LogStreamer is an optional Backend capability for live Server-Sent Events
// container log streaming (`follow=1`).
type LogStreamer interface {
	StreamLogs(ctx context.Context, reference string, tail int, onLine func(line string) error) error
}

// ContainerUpdater is an optional Backend capability that pulls the latest
// image for an existing container and recreates it with its preserved config,
// volumes, ports, and networks.
type ContainerUpdater interface {
	UpdateContainer(ctx context.Context, reference string) (DockerContainer, error)
}

// streamLineDemuxer incrementally decodes both Docker/Podman 8-byte
// multiplexed log frames and raw TTY byte streams into complete lines.
type streamLineDemuxer struct {
	buf         []byte
	mode        int // 0=unknown, 1=multiplexed, 2=raw
	pendingLine bytes.Buffer
}

func (d *streamLineDemuxer) push(chunk []byte, emit func(string) error) error {
	if len(chunk) == 0 {
		return nil
	}
	d.buf = append(d.buf, chunk...)
	if d.mode == 0 {
		if len(d.buf) < 8 {
			return nil
		}
		if (d.buf[0] == 1 || d.buf[0] == 2) && d.buf[1] == 0 && d.buf[2] == 0 && d.buf[3] == 0 {
			size := binary.BigEndian.Uint32(d.buf[4:8])
			if size <= 8<<20 {
				d.mode = 1
			} else {
				d.mode = 2
			}
		} else {
			d.mode = 2
		}
	}
	if d.mode == 2 {
		data := d.buf
		d.buf = nil
		return d.emitBytes(data, emit)
	}
	for len(d.buf) >= 8 {
		streamType := d.buf[0]
		if (streamType != 1 && streamType != 2 && streamType != 0) || d.buf[1] != 0 || d.buf[2] != 0 || d.buf[3] != 0 {
			// Fallback to raw if framing diverges mid-stream.
			d.mode = 2
			data := d.buf
			d.buf = nil
			return d.emitBytes(data, emit)
		}
		frameLen := int(binary.BigEndian.Uint32(d.buf[4:8]))
		if len(d.buf) < 8+frameLen {
			break
		}
		payload := d.buf[8 : 8+frameLen]
		d.buf = d.buf[8+frameLen:]
		if err := d.emitBytes(payload, emit); err != nil {
			return err
		}
	}
	return nil
}

func (d *streamLineDemuxer) emitBytes(data []byte, emit func(string) error) error {
	for _, b := range data {
		if b == '\n' {
			line := strings.TrimRight(d.pendingLine.String(), "\r")
			d.pendingLine.Reset()
			if err := emit(sanitizeLogLine(line)); err != nil {
				return err
			}
			continue
		}
		if d.pendingLine.Len() < 4096 {
			d.pendingLine.WriteByte(b)
		}
	}
	return nil
}

func sanitizeLogLine(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\t' {
			return ' '
		}
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
}

// StreamLogs streams live container logs via Podman/Docker `follow=1`.
func (b *LiveBackend) StreamLogs(ctx context.Context, reference string, tail int, onLine func(line string) error) error {
	count := normalizeTail(tail)
	if _, err := b.inspectContainer(ctx, reference); err != nil {
		return err
	}
	encoded, err := encodeSegment(reference)
	if err != nil {
		return err
	}
	params := url.Values{}
	params.Set("stdout", "1")
	params.Set("stderr", "1")
	params.Set("follow", "1")
	params.Set("tail", strconv.Itoa(count))
	params.Set("timestamps", "0")

	demux := &streamLineDemuxer{}
	res, err := b.stream(ctx, http.MethodGet, "/containers/"+encoded+"/logs?"+params.Encode(), 30*time.Minute, func(chunk []byte) error {
		return demux.push(chunk, onLine)
	})
	if err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return err
	}
	if res.status < 200 || res.status >= 300 {
		return b.failure(res, apiContext{label: "实时追踪容器日志", notFound: "找不到指定的容器。"})
	}
	return nil
}

// UpdateContainer pulls the container's image tag and recreates the container
// with its preserved config, port bindings, mounts/volumes, and networks.
func (b *LiveBackend) UpdateContainer(ctx context.Context, reference string) (DockerContainer, error) {
	encoded, err := encodeSegment(reference)
	if err != nil {
		return DockerContainer{}, err
	}
	// 1. Raw inspect to capture full create payload.
	res, err := b.send(ctx, http.MethodGet, "/containers/"+encoded+"/json", apiOptions{})
	if err != nil {
		return DockerContainer{}, err
	}
	if res.status < 200 || res.status >= 300 {
		return DockerContainer{}, b.failure(res, apiContext{label: "读取容器配置", notFound: "找不到指定的容器。"})
	}
	var raw map[string]any
	if err := json.Unmarshal(res.body, &raw); err != nil {
		return DockerContainer{}, unavailable("无法解析容器配置 JSON。")
	}
	name, _ := raw["Name"].(string)
	name = strings.TrimPrefix(strings.TrimSpace(name), "/")
	cfg, _ := raw["Config"].(map[string]any)
	if cfg == nil {
		return DockerContainer{}, unavailable("容器缺少 Config 定义，无法自动重建。")
	}
	image, _ := cfg["Image"].(string)
	image = strings.TrimSpace(image)
	if image == "" {
		return DockerContainer{}, model.NewAppError(400, "VALIDATION_ERROR", "容器未记录镜像标签，无法自动拉取更新。")
	}
	wasRunning := false
	if state, ok := raw["State"].(map[string]any); ok {
		wasRunning, _ = state["Running"].(bool)
	}

	// 2. Pull latest image before touching the running container!
	if _, err := b.PullImage(ctx, image, nil); err != nil {
		return DockerContainer{}, err
	}

	// 3. Build create payload preserving Config, HostConfig, and NetworkingConfig.
	createBody := map[string]any{}
	for _, k := range []string{"Hostname", "User", "ExposedPorts", "Tty", "OpenStdin", "Env", "Cmd", "Healthcheck", "Image", "Volumes", "WorkingDir", "Entrypoint", "Labels", "StopSignal"} {
		if v, ok := cfg[k]; ok && v != nil {
			createBody[k] = v
		}
	}
	if hc, ok := raw["HostConfig"].(map[string]any); ok && hc != nil {
		createBody["HostConfig"] = hc
	}
	if ns, ok := raw["NetworkSettings"].(map[string]any); ok && ns != nil {
		if nets, ok := ns["Networks"].(map[string]any); ok && len(nets) > 0 {
			endpoints := map[string]any{}
			for netName, netVal := range nets {
				if nv, ok := netVal.(map[string]any); ok {
					ep := map[string]any{}
					if aliases, ok := nv["Aliases"]; ok && aliases != nil {
						ep["Aliases"] = aliases
					}
					endpoints[netName] = ep
				}
			}
			createBody["NetworkingConfig"] = map[string]any{"EndpointsConfig": endpoints}
		}
	}

	// 4. Stop (if running) and RENAME old container instead of deleting it so
	// we can roll back losslessly if recreating or starting the new container fails.
	if wasRunning {
		stopRes, stopErr := b.send(ctx, http.MethodPost, "/containers/"+encoded+"/stop?t=10", apiOptions{allow: []int{204, 304}})
		if stopErr != nil {
			return DockerContainer{}, stopErr
		}
		if stopRes.status >= 400 && stopRes.status != 304 {
			return DockerContainer{}, b.failure(stopRes, apiContext{label: "停止旧容器"})
		}
	}
	backupName := ""
	if name != "" {
		backupName = fmt.Sprintf("%s-vantage-rollback-%d", name, time.Now().UnixNano())
		renRes, renErr := b.send(ctx, http.MethodPost, "/containers/"+encoded+"/rename?name="+url.QueryEscape(backupName), apiOptions{allow: []int{204}})
		if renErr != nil || renRes.status >= 400 {
			// Restore running state if rename failed before anything was lost.
			if wasRunning {
				rbCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				_, _ = b.Start(rbCtx, reference)
				cancel()
			}
			if renErr != nil {
				return DockerContainer{}, renErr
			}
			return DockerContainer{}, b.failure(renRes, apiContext{label: "备份重命名旧容器"})
		}
	}

	rollbackOld := func(newID string) {
		rbCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if newID != "" {
			if encNew, err := encodeSegment(newID); err == nil {
				_, _ = b.send(rbCtx, http.MethodDelete, "/containers/"+encNew+"?v=0&force=1", apiOptions{allow: []int{204, 404}})
			}
		}
		if backupName != "" && name != "" {
			_, _ = b.send(rbCtx, http.MethodPost, "/containers/"+encoded+"/rename?name="+url.QueryEscape(name), apiOptions{allow: []int{204}})
		}
		if wasRunning {
			_, _ = b.Start(rbCtx, reference)
		}
	}

	// 5. Recreate and start the new container; roll back to the preserved old
	// container on any create/start error.
	createPath := "/containers/create"
	if name != "" {
		createPath += "?name=" + url.QueryEscape(name)
	}
	createRes, createErr := b.send(ctx, http.MethodPost, createPath, apiOptions{jsonBody: createBody, hasJSON: true, allow: []int{201}})
	if createErr != nil {
		rollbackOld("")
		return DockerContainer{}, fmt.Errorf("重建容器失败，已自动回滚原容器：%w", createErr)
	}
	if createRes.status < 200 || createRes.status >= 300 {
		rollbackOld("")
		return DockerContainer{}, b.failure(createRes, apiContext{label: "重建容器（已自动回滚原容器）"})
	}
	var created struct {
		ID string `json:"Id"`
	}
	if err := json.Unmarshal(createRes.body, &created); err != nil || created.ID == "" {
		rollbackOld("")
		return DockerContainer{}, unavailable("容器重建后未返回新容器 ID，已自动回滚原容器。")
	}
	if wasRunning {
		if _, err := b.Start(ctx, created.ID); err != nil {
			rollbackOld(created.ID)
			return DockerContainer{}, fmt.Errorf("新容器启动失败，已自动恢复原容器：%w", err)
		}
	}

	// 6. New container is live; remove the renamed old backup container (volumes preserved: v=0).
	_, _ = b.send(ctx, http.MethodDelete, "/containers/"+encoded+"?v=0&force=1", apiOptions{allow: []int{204, 404}})
	return b.inspectContainer(ctx, created.ID)
}

// StreamLogs implements LogStreamer for DemoBackend.
func (b *DemoBackend) StreamLogs(ctx context.Context, reference string, tail int, onLine func(line string) error) error {
	initial, err := b.Logs(ctx, reference, tail)
	if err != nil {
		return err
	}
	for _, line := range initial.Lines {
		if err := onLine(line); err != nil {
			return err
		}
	}
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	seq := 1
	for {
		select {
		case <-ctx.Done():
			return nil
		case now := <-ticker.C:
			msg := fmt.Sprintf("%s [live] %s heartbeat #%d ok", now.Format(time.RFC3339), initial.Name, seq)
			seq++
			if err := onLine(msg); err != nil {
				return err
			}
		}
	}
}

// UpdateContainer implements ContainerUpdater for DemoBackend.
func (b *DemoBackend) UpdateContainer(ctx context.Context, reference string) (DockerContainer, error) {
	return b.Restart(ctx, reference)
}
