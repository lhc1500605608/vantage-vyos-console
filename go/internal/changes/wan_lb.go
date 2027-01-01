package changes

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

const (
	ActPPPoeDistanceSet       = "pppoe.distance.set"
	ActWanLoadBalancingUpsert = "wan.load_balancing.upsert"
	ActWanLoadBalancingDelete = "wan.load_balancing.delete"
)

type PPPoeDistanceSetPayload struct {
	Name     string `json:"name"`
	Distance int    `json:"distance"`
}

type WanLBInterfaceSpec struct {
	Interface    string `json:"interface"`
	Weight       int    `json:"weight"`
	Nexthop      string `json:"nexthop,omitempty"`
	PingTarget   string `json:"pingTarget,omitempty"`
	FailureCount int    `json:"failureCount,omitempty"`
	SuccessCount int    `json:"successCount,omitempty"`
}

type WanLBUpsertPayload struct {
	Mode             string               `json:"mode"` // "weighted" | "failover"
	InboundInterface string               `json:"inboundInterface"`
	StickyInbound    bool                 `json:"stickyInbound"`
	DisableSourceNat bool                 `json:"disableSourceNat"`
	Interfaces       []WanLBInterfaceSpec `json:"interfaces"`
}

type WanLBDeletePayload struct {
	Confirm bool `json:"confirm"`
}

type pppoeDistanceDraft struct {
	Name     string `json:"name"`
	Distance int    `json:"distance"`
}

type wanLBUpsertDraft struct {
	Mode             string               `json:"mode"`
	InboundInterface string               `json:"inboundInterface"`
	StickyInbound    bool                 `json:"stickyInbound"`
	DisableSourceNat bool                 `json:"disableSourceNat"`
	Interfaces       []WanLBInterfaceSpec `json:"interfaces"`
}

func preparePPPoeDistanceSet(ctx *PrepareContext, payload json.RawMessage) (*PreparedChange, error) {
	d, err := decodeStrict[pppoeDistanceDraft](payload)
	if err != nil {
		return nil, err
	}
	d.Name = strings.TrimSpace(d.Name)
	if !validPPPoeName(d.Name) {
		return nil, validationError("PPPoE 会话名称无效（示例：pppoe0）。")
	}
	if d.Distance < 1 || d.Distance > 255 {
		return nil, validationError("默认路由优先级（distance）须在 1–255 之间，数值越小优先级越高。")
	}
	if len(ctx.Interfaces) > 0 {
		found := false
		for _, s := range ctx.Interfaces {
			if s.Name == d.Name {
				found = true
				break
			}
		}
		if !found {
			return nil, Errorf(404, "NOT_FOUND", "未找到 PPPoE 会话 %s。", d.Name)
		}
	}
	action := NewAction(ActPPPoeDistanceSet, PPPoeDistanceSetPayload{
		Name:     d.Name,
		Distance: d.Distance,
	})
	return finish(
		action,
		fmt.Sprintf("调整 %s 默认路由优先级为 %d", d.Name, d.Distance),
		fmt.Sprintf("设置 default-route-distance=%d（数值越小越优先作为默认出口）", d.Distance),
		"medium",
	)
}

func prepareWanLoadBalancingUpsert(ctx *PrepareContext, payload json.RawMessage) (*PreparedChange, error) {
	d, err := decodeStrict[wanLBUpsertDraft](payload)
	if err != nil {
		return nil, err
	}
	d.Mode = strings.TrimSpace(d.Mode)
	if d.Mode != "weighted" && d.Mode != "failover" {
		return nil, validationError("双拨模式仅支持 weighted（按权重均衡）或 failover（主备故障切换）。")
	}
	d.InboundInterface = strings.TrimSpace(d.InboundInterface)
	if d.InboundInterface == "" || runeLen(d.InboundInterface) > 24 {
		return nil, validationError("请选择有效的内网入站接口（例如 br0 或 eth1）。")
	}
	if len(ctx.Interfaces) > 0 {
		inFound := false
		for _, iface := range ctx.Interfaces {
			if iface.Name == d.InboundInterface {
				inFound = true
				break
			}
		}
		if !inFound {
			return nil, validationError("入站接口 %s 不存在。", d.InboundInterface)
		}
	}
	if len(d.Interfaces) < 2 || len(d.Interfaces) > 8 {
		return nil, validationError("双拨/多线策略至少需要选择 2 条、最多 8 条出口线路。")
	}

	seen := map[string]bool{}
	cleaned := make([]WanLBInterfaceSpec, 0, len(d.Interfaces))
	parts := make([]string, 0, len(d.Interfaces))
	for _, item := range d.Interfaces {
		iface := strings.TrimSpace(item.Interface)
		if iface == "" || runeLen(iface) > 24 {
			return nil, validationError("存在无效的出口接口名。")
		}
		if iface == d.InboundInterface {
			return nil, validationError("出口线路 %s 不能与入站内网接口相同。", iface)
		}
		if seen[iface] {
			return nil, validationError("出口线路 %s 重复。", iface)
		}
		seen[iface] = true

		weight := item.Weight
		if weight <= 0 {
			weight = 1
		}
		if weight > 255 {
			return nil, validationError("线路 %s 权重须在 1–255 之间。", iface)
		}

		nexthop := strings.TrimSpace(item.Nexthop)
		if nexthop == "" {
			nexthop = "dhcp"
		}
		if nexthop != "dhcp" && !isValidIpv4(nexthop) {
			return nil, validationError("线路 %s 下一跳必须是 dhcp 或有效 IPv4 地址。", iface)
		}

		pingTarget := strings.TrimSpace(item.PingTarget)
		if pingTarget == "" {
			pingTarget = "223.5.5.5"
		}
		if !isValidIpv4(pingTarget) {
			return nil, validationError("线路 %s 健康探测目标必须是有效 IPv4 地址。", iface)
		}

		failCount := item.FailureCount
		if failCount <= 0 {
			failCount = 3
		}
		if failCount > 20 {
			return nil, validationError("线路 %s 失败阈值须在 1–20 之间。", iface)
		}
		succCount := item.SuccessCount
		if succCount <= 0 {
			succCount = 2
		}
		if succCount > 20 {
			return nil, validationError("线路 %s 恢复阈值须在 1–20 之间。", iface)
		}

		cleaned = append(cleaned, WanLBInterfaceSpec{
			Interface:    iface,
			Weight:       weight,
			Nexthop:      nexthop,
			PingTarget:   pingTarget,
			FailureCount: failCount,
			SuccessCount: succCount,
		})
		parts = append(parts, fmt.Sprintf("%s(权重 %d)", iface, weight))
	}

	action := NewAction(ActWanLoadBalancingUpsert, WanLBUpsertPayload{
		Mode:             d.Mode,
		InboundInterface: d.InboundInterface,
		StickyInbound:    d.StickyInbound,
		DisableSourceNat: d.DisableSourceNat,
		Interfaces:       cleaned,
	})
	modeLabel := "双拨按权重负载均衡"
	if d.Mode == "failover" {
		modeLabel = "双拨主备故障切换"
	}
	return finish(
		action,
		fmt.Sprintf("配置%s（%d 条线路）", modeLabel, len(cleaned)),
		fmt.Sprintf("入站 %s · %s", d.InboundInterface, strings.Join(parts, " / ")),
		"high",
	)
}

func prepareWanLoadBalancingDelete(_ *PrepareContext, _ json.RawMessage) (*PreparedChange, error) {
	action := NewAction(ActWanLoadBalancingDelete, WanLBDeletePayload{Confirm: true})
	return finish(
		action,
		"清除 WAN 双拨负载均衡策略",
		"移除 load-balancing wan 配置，恢复为按默认路由优先级转发",
		"high",
	)
}

func pppoeDistanceSetOps(p PPPoeDistanceSetPayload) []VyosOp {
	return []VyosOp{
		setOp([]string{"interfaces", "pppoe", p.Name, "default-route-distance"}, strconv.Itoa(p.Distance)),
	}
}

func wanLoadBalancingUpsertOps(p WanLBUpsertPayload) []VyosOp {
	ops := []VyosOp{
		deleteOp([]string{"load-balancing", "wan"}),
	}
	if p.StickyInbound {
		ops = append(ops, VyosOp{Op: "set", Path: []string{"load-balancing", "wan", "sticky-connections", "inbound"}})
	}
	if p.DisableSourceNat {
		ops = append(ops, VyosOp{Op: "set", Path: []string{"load-balancing", "wan", "disable-source-nat"}})
	}
	for _, item := range p.Interfaces {
		hbase := []string{"load-balancing", "wan", "interface-health", item.Interface}
		ops = append(ops,
			setOp(appendCopy(hbase, "nexthop"), item.Nexthop),
			setOp(appendCopy(hbase, "failure-count"), strconv.Itoa(item.FailureCount)),
			setOp(appendCopy(hbase, "success-count"), strconv.Itoa(item.SuccessCount)),
			setOp(appendCopy(hbase, "test", "10", "type"), "ping"),
			setOp(appendCopy(hbase, "test", "10", "target"), item.PingTarget),
		)
	}
	rbase := []string{"load-balancing", "wan", "rule", "10"}
	desc := "Vantage 双拨均衡"
	if p.Mode == "failover" {
		desc = "Vantage 双拨主备切换"
	}
	ops = append(ops,
		setOp(appendCopy(rbase, "description"), desc),
		setOp(appendCopy(rbase, "inbound-interface"), p.InboundInterface),
		setOp(appendCopy(rbase, "protocol"), "all"),
	)
	if p.Mode == "failover" {
		ops = append(ops, VyosOp{Op: "set", Path: appendCopy(rbase, "failover")})
	}
	for _, item := range p.Interfaces {
		ops = append(ops, setOp(appendCopy(rbase, "interface", item.Interface, "weight"), strconv.Itoa(item.Weight)))
	}
	return ops
}

func wanLoadBalancingDeleteOps() []VyosOp {
	return []VyosOp{deleteOp([]string{"load-balancing", "wan"})}
}
