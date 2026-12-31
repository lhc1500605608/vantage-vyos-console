// Package registry provides a small, bounded read-only client for the public
// Docker Hub discovery API. It never handles private registry credentials and
// only connects to the operator-configured Hub-compatible API origin.
package registry

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	DefaultBaseURL          = "https://hub.docker.com"
	domesticFallbackBaseURL = "https://1ms.run"
	maxSearchBody           = 2 << 20
	maxDetailBody           = 4 << 20
	maxTagsBody             = 3 << 20
	maxCacheItems           = 128
)

var (
	componentRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,126}$`)
	tagRe       = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)
	dateLayouts = []string{time.RFC3339Nano, time.RFC3339, "01/02/2006 15:04:05", "1/2/2006 15:04:05"}
)

// Image is the normalized search result shown by the console.
type Image struct {
	Repository  string `json:"repository"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Official    bool   `json:"official"`
	Automated   bool   `json:"automated"`
	Stars       int64  `json:"stars"`
	Pulls       int64  `json:"pulls"`
}

type SearchResult struct {
	Query    string  `json:"query"`
	Page     int     `json:"page"`
	PageSize int     `json:"pageSize"`
	Total    int64   `json:"total"`
	HasMore  bool    `json:"hasMore"`
	Items    []Image `json:"items"`
}

type Tag struct {
	Name          string   `json:"name"`
	SizeBytes     int64    `json:"sizeBytes"`
	LastUpdated   string   `json:"lastUpdated,omitempty"`
	Digest        string   `json:"digest,omitempty"`
	Architectures []string `json:"architectures"`
}

type Repository struct {
	Image
	LastUpdated string `json:"lastUpdated,omitempty"`
	Tags        []Tag  `json:"tags"`
}

// UpstreamError is safe to turn into an API error. Body text from the upstream
// service is deliberately never copied into the error or logs.
type UpstreamError struct {
	Status int
	Reason string
}

func (e *UpstreamError) Error() string { return e.Reason }

// ValidRepositoryPart reports whether s is a safe Docker Hub namespace/name component.
func ValidRepositoryPart(s string) bool { return componentRe.MatchString(s) }

// ValidTag reports whether s is a syntactically valid OCI tag.
func ValidTag(s string) bool { return tagRe.MatchString(s) }

// CanonicalReference returns the fully qualified Docker Hub pull reference.
func CanonicalReference(repository, tag string) string {
	return "docker.io/" + repository + ":" + tag
}

type cacheEntry struct {
	expires time.Time
	value   json.RawMessage
}

// Client is safe for concurrent use. Its cache stores only public catalog data.
type Client struct {
	baseURL         string
	fallbackBaseURL string
	http            *http.Client
	ttl             time.Duration
	now             func() time.Time
	mu              sync.Mutex
	cache           map[string]cacheEntry
}

func New(baseURL string, timeout time.Duration, ttl time.Duration) (*Client, error) {
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	parsed, err := url.Parse(baseURL)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, errors.New("registry: invalid Docker Hub-compatible API base URL")
	}
	if parsed.Scheme == "http" {
		host := strings.ToLower(parsed.Hostname())
		if host != "127.0.0.1" && host != "localhost" && host != "::1" {
			return nil, errors.New("registry: plain HTTP is only accepted for a loopback test/mirror endpoint")
		}
	}
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	if ttl <= 0 {
		ttl = time.Minute
	}
	fallback := ""
	if strings.EqualFold(parsed.Hostname(), "hub.docker.com") && strings.EqualFold(parsed.Scheme, "https") {
		fallback = domesticFallbackBaseURL
	}
	return &Client{baseURL: baseURL, fallbackBaseURL: fallback, http: &http.Client{Timeout: timeout}, ttl: ttl, now: time.Now, cache: map[string]cacheEntry{}}, nil
}

func (c *Client) getJSON(ctx context.Context, path string, query url.Values, maxBytes int64, dst any) error {
	return c.getJSONFrom(ctx, c.baseURL, path, query, maxBytes, dst)
}

func (c *Client) getJSONFrom(ctx context.Context, origin, path string, query url.Values, maxBytes int64, dst any) error {
	cacheKey := origin + path + "?" + query.Encode()
	c.mu.Lock()
	if entry, ok := c.cache[cacheKey]; ok && c.now().Before(entry.expires) {
		c.mu.Unlock()
		return json.Unmarshal(entry.value, dst)
	}
	c.mu.Unlock()

	endpoint := origin + path
	if encoded := query.Encode(); encoded != "" {
		endpoint += "?" + encoded
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "Vantage-router-console/0.1 (+https://github.com/lhc1500605608/vantage-vyos-console)")
	resp, err := c.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return &UpstreamError{Status: 0, Reason: "无法连接镜像仓库目录服务。"}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		switch resp.StatusCode {
		case http.StatusNotFound:
			return &UpstreamError{Status: 404, Reason: "镜像仓库中找不到该公开镜像。"}
		case http.StatusTooManyRequests:
			return &UpstreamError{Status: 429, Reason: "镜像仓库公共接口暂时限流，请稍后重试。"}
		case http.StatusBadRequest:
			return &UpstreamError{Status: 400, Reason: "镜像仓库拒绝了搜索条件。"}
		default:
			return &UpstreamError{Status: resp.StatusCode, Reason: fmt.Sprintf("镜像仓库目录服务返回 HTTP %d。", resp.StatusCode)}
		}
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return &UpstreamError{Status: 0, Reason: "读取镜像仓库响应失败。"}
	}
	if int64(len(raw)) > maxBytes {
		return &UpstreamError{Status: 0, Reason: "镜像仓库响应超过安全大小上限。"}
	}
	// Validate JSON before caching so a malformed upstream reply is never retained.
	var check any
	if err := json.Unmarshal(raw, &check); err != nil {
		return &UpstreamError{Status: 0, Reason: "镜像仓库返回了无法解析的数据。"}
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return &UpstreamError{Status: 0, Reason: "镜像仓库响应结构不受支持。"}
	}
	c.mu.Lock()
	if len(c.cache) >= maxCacheItems {
		now := c.now()
		for key, entry := range c.cache {
			if !now.Before(entry.expires) {
				delete(c.cache, key)
			}
		}
		if len(c.cache) >= maxCacheItems {
			for key := range c.cache {
				delete(c.cache, key)
				if len(c.cache) < maxCacheItems {
					break
				}
			}
		}
	}
	c.cache[cacheKey] = cacheEntry{expires: c.now().Add(c.ttl), value: append(json.RawMessage(nil), raw...)}
	c.mu.Unlock()
	return nil
}

type searchResponse struct {
	Count   int64 `json:"count"`
	Results []struct {
		RepoName         string `json:"repo_name"`
		ShortDescription string `json:"short_description"`
		StarCount        int64  `json:"star_count"`
		PullCount        int64  `json:"pull_count"`
		IsAutomated      bool   `json:"is_automated"`
		IsOfficial       bool   `json:"is_official"`
	} `json:"results"`
}

// Search queries public repositories with bounded pagination.
func (c *Client) Search(ctx context.Context, query string, page, pageSize int) (SearchResult, error) {
	query = strings.TrimSpace(query)
	if query == "" || utf8.RuneCountInString(query) > 100 || strings.ContainsAny(query, "\x00\r\n") {
		return SearchResult{}, errors.New("registry: search query must contain 1–100 printable characters")
	}
	if page < 1 {
		page = 1
	}
	if pageSize < 1 {
		pageSize = 20
	}
	if pageSize > 50 {
		pageSize = 50
	}
	q := url.Values{"query": {query}, "page": {fmt.Sprint(page)}, "page_size": {fmt.Sprint(pageSize)}}
	var raw searchResponse
	if err := c.getJSON(ctx, "/v2/search/repositories/", q, maxSearchBody, &raw); err != nil {
		if c.fallbackBaseURL != "" && registryFallbackEligible(err) {
			return c.searchDomestic(ctx, query, page, pageSize)
		}
		return SearchResult{}, err
	}
	result := SearchResult{Query: query, Page: page, PageSize: pageSize, Total: raw.Count, Items: make([]Image, 0, len(raw.Results))}
	for _, item := range raw.Results {
		repository := strings.ToLower(strings.TrimSpace(item.RepoName))
		official := item.IsOfficial
		if official && !strings.Contains(repository, "/") {
			repository = "library/" + repository
		}
		parts := strings.Split(repository, "/")
		if len(parts) != 2 || !componentRe.MatchString(parts[0]) || !componentRe.MatchString(parts[1]) {
			continue
		}
		display := repository
		if official && parts[0] == "library" {
			display = parts[1]
		}
		result.Items = append(result.Items, Image{
			Repository: repository, Name: display, Description: cleanText(item.ShortDescription, 320),
			Official: official, Automated: item.IsAutomated, Stars: maxInt64(item.StarCount, 0), Pulls: maxInt64(item.PullCount, 0),
		})
	}
	result.HasMore = int64(page*pageSize) < raw.Count && len(raw.Results) > 0
	return result, nil
}

type detailResponse struct {
	Name        string `json:"name"`
	Namespace   string `json:"namespace"`
	Description string `json:"description"`
	IsOfficial  bool   `json:"is_official"`
	IsAutomated bool   `json:"is_automated"`
	StarCount   int64  `json:"star_count"`
	PullCount   int64  `json:"pull_count"`
	LastUpdated string `json:"last_updated"`
}

type tagsResponse struct {
	Count   int64 `json:"count"`
	Results []struct {
		Name        string `json:"name"`
		FullSize    int64  `json:"full_size"`
		LastUpdated string `json:"last_updated"`
		Digest      string `json:"digest"`
		Images      []struct {
			Architecture string `json:"architecture"`
			OS           string `json:"os"`
		} `json:"images"`
	} `json:"results"`
}

// Repository returns normalized public metadata and recent tags. It accepts only
// two validated Docker Hub path components and never accepts a caller-supplied URL.
func (c *Client) Repository(ctx context.Context, namespace, name string, limit int) (Repository, error) {
	if !componentRe.MatchString(namespace) || !componentRe.MatchString(name) {
		return Repository{}, errors.New("registry: invalid repository component")
	}
	if limit < 1 {
		limit = 30
	}
	if limit > 100 {
		limit = 100
	}
	basePath := "/v2/repositories/" + url.PathEscape(namespace) + "/" + url.PathEscape(name)
	var detail detailResponse
	if err := c.getJSON(ctx, basePath+"/", url.Values{}, maxDetailBody, &detail); err != nil {
		if c.fallbackBaseURL != "" && registryFallbackEligible(err) {
			return c.repositoryDomestic(ctx, namespace, name, limit)
		}
		return Repository{}, err
	}
	var rawTags tagsResponse
	tagQuery := url.Values{"page_size": {fmt.Sprint(limit)}, "ordering": {"last_updated"}}
	if err := c.getJSON(ctx, basePath+"/tags/", tagQuery, maxTagsBody, &rawTags); err != nil {
		if c.fallbackBaseURL != "" && registryFallbackEligible(err) {
			return c.repositoryDomestic(ctx, namespace, name, limit)
		}
		return Repository{}, err
	}
	official := detail.IsOfficial || namespace == "library"
	display := namespace + "/" + name
	if official && namespace == "library" {
		display = name
	}
	result := Repository{
		Image: Image{
			Repository: namespace + "/" + name, Name: display, Description: cleanText(detail.Description, 600),
			Official: official, Automated: detail.IsAutomated, Stars: maxInt64(detail.StarCount, 0), Pulls: maxInt64(detail.PullCount, 0),
		},
		LastUpdated: normalizeTime(detail.LastUpdated), Tags: make([]Tag, 0, len(rawTags.Results)),
	}
	for _, item := range rawTags.Results {
		if !tagRe.MatchString(item.Name) {
			continue
		}
		archSet := map[string]bool{}
		for _, image := range item.Images {
			architecture := cleanText(image.Architecture, 32)
			if architecture == "" || architecture == "unknown" {
				continue
			}
			label := architecture
			if osName := cleanText(image.OS, 16); osName != "" && osName != "unknown" {
				label = osName + "/" + architecture
			}
			archSet[label] = true
		}
		arches := make([]string, 0, len(archSet))
		for arch := range archSet {
			arches = append(arches, arch)
		}
		sort.Strings(arches)
		digest := strings.TrimSpace(item.Digest)
		if !strings.HasPrefix(digest, "sha256:") || len(digest) > 80 {
			digest = ""
		}
		result.Tags = append(result.Tags, Tag{Name: item.Name, SizeBytes: maxInt64(item.FullSize, 0), LastUpdated: normalizeTime(item.LastUpdated), Digest: digest, Architectures: arches})
	}
	return result, nil
}

type domesticEnvelope[T any] struct {
	Code int    `json:"code"`
	Msg  string `json:"msg"`
	Data T      `json:"data"`
}

type domesticSearchData struct {
	Total int64 `json:"total"`
	List  []struct {
		Name           string `json:"name"`
		Namespace      string `json:"namespace"`
		Registry       string `json:"registry"`
		RepositoryName string `json:"repository_name"`
		Description    string `json:"description"`
		PullCount      int64  `json:"pull_count"`
		StarCount      int64  `json:"star_count"`
		IsOfficial     bool   `json:"is_official"`
		IsAutomated    bool   `json:"is_automated"`
	} `json:"list"`
}

type domesticDetailData struct {
	Description string `json:"description"`
	IsOfficial  bool   `json:"is_official"`
	IsAutomated bool   `json:"is_automated"`
	StarCount   int64  `json:"star_count"`
	PullCount   int64  `json:"pull_count"`
	LastUpdated string `json:"last_updated"`
}

type domesticTagList struct {
	Total int64 `json:"total"`
	List  []struct {
		TagName string `json:"tag_name"`
		Images  []struct {
			Digest     string `json:"digest"`
			Arch       string `json:"architecture"`
			OS         string `json:"os"`
			Size       int64  `json:"size"`
			LastPushed string `json:"last_pushed"`
		} `json:"images"`
	} `json:"list"`
}

func registryFallbackEligible(err error) bool {
	var upstream *UpstreamError
	if !errors.As(err, &upstream) {
		return false
	}
	return upstream.Status == 0 || upstream.Status == 429 || upstream.Status >= 500
}

func (c *Client) domesticError(err error) error {
	if err == nil {
		return nil
	}
	if _, ok := err.(*UpstreamError); ok {
		return err
	}
	return &UpstreamError{Status: 0, Reason: "无法连接镜像仓库目录服务。"}
}

func (c *Client) searchDomestic(ctx context.Context, query string, page, pageSize int) (SearchResult, error) {
	q := url.Values{"query": {query}, "page": {fmt.Sprint(page)}, "page_size": {fmt.Sprint(pageSize)}}
	var envelope domesticEnvelope[domesticSearchData]
	if err := c.getJSONFrom(ctx, c.fallbackBaseURL, "/api/v1/registry/search", q, maxSearchBody, &envelope); err != nil {
		return SearchResult{}, c.domesticError(err)
	}
	if envelope.Code != 0 {
		return SearchResult{}, &UpstreamError{Status: 502, Reason: "国内镜像目录暂时无法返回搜索结果。"}
	}
	result := SearchResult{Query: query, Page: page, PageSize: pageSize, Total: maxInt64(envelope.Data.Total, 0), Items: make([]Image, 0, len(envelope.Data.List))}
	for _, item := range envelope.Data.List {
		if item.Registry != "" && !strings.EqualFold(item.Registry, "docker.io") {
			continue
		}
		repository := strings.ToLower(strings.TrimSpace(item.RepositoryName))
		if repository == "" && item.Namespace != "" && item.Name != "" {
			repository = strings.ToLower(item.Namespace + "/" + item.Name)
		}
		parts := strings.Split(repository, "/")
		if len(parts) != 2 || !componentRe.MatchString(parts[0]) || !componentRe.MatchString(parts[1]) {
			continue
		}
		display := repository
		if item.IsOfficial && parts[0] == "library" {
			display = parts[1]
		}
		result.Items = append(result.Items, Image{Repository: repository, Name: display, Description: cleanText(item.Description, 320), Official: item.IsOfficial, Automated: item.IsAutomated, Stars: maxInt64(item.StarCount, 0), Pulls: maxInt64(item.PullCount, 0)})
	}
	result.HasMore = int64(page*pageSize) < result.Total && len(result.Items) > 0
	return result, nil
}

func (c *Client) repositoryDomestic(ctx context.Context, namespace, name string, limit int) (Repository, error) {
	repository := namespace + "/" + name
	detailQuery := url.Values{"registry": {"docker.io"}, "repositories": {repository}}
	var detail domesticEnvelope[domesticDetailData]
	if err := c.getJSONFrom(ctx, c.fallbackBaseURL, "/api/v1/registry/get_detail", detailQuery, maxDetailBody, &detail); err != nil {
		return Repository{}, c.domesticError(err)
	}
	if detail.Code != 0 {
		return Repository{}, &UpstreamError{Status: 404, Reason: "镜像仓库中找不到该公开镜像。"}
	}
	tagQuery := url.Values{"registry": {"docker.io"}, "repositories": {repository}, "page": {"1"}, "page_size": {fmt.Sprint(limit)}, "search": {""}, "sort_by": {"last_updated"}, "sort_order": {"desc"}}
	var tags domesticEnvelope[domesticTagList]
	if err := c.getJSONFrom(ctx, c.fallbackBaseURL, "/api/v1/registry/get_tags", tagQuery, maxTagsBody, &tags); err != nil {
		return Repository{}, c.domesticError(err)
	}
	if tags.Code != 0 {
		return Repository{}, &UpstreamError{Status: 502, Reason: "国内镜像目录暂时无法返回标签。"}
	}
	official := detail.Data.IsOfficial || namespace == "library"
	display := repository
	if official && namespace == "library" {
		display = name
	}
	result := Repository{
		Image:       Image{Repository: repository, Name: display, Description: cleanText(detail.Data.Description, 600), Official: official, Automated: detail.Data.IsAutomated, Stars: maxInt64(detail.Data.StarCount, 0), Pulls: maxInt64(detail.Data.PullCount, 0)},
		LastUpdated: normalizeTime(detail.Data.LastUpdated), Tags: make([]Tag, 0, len(tags.Data.List)),
	}
	for _, item := range tags.Data.List {
		if !tagRe.MatchString(item.TagName) {
			continue
		}
		archSet := map[string]bool{}
		var size int64
		digest := ""
		lastUpdated := ""
		for _, image := range item.Images {
			arch := cleanText(image.Arch, 32)
			if arch == "" || arch == "unknown" {
				continue
			}
			osName := cleanText(image.OS, 16)
			label := arch
			if osName != "" && osName != "unknown" {
				label = osName + "/" + arch
			}
			archSet[label] = true
			if image.Size > size {
				size = image.Size
			}
			if updated := normalizeTime(image.LastPushed); updated > lastUpdated {
				lastUpdated = updated
			}
			if (digest == "" || (osName == "linux" && arch == "amd64")) && strings.HasPrefix(strings.TrimSpace(image.Digest), "sha256:") && len(image.Digest) <= 80 {
				digest = strings.TrimSpace(image.Digest)
			}
		}
		arches := make([]string, 0, len(archSet))
		for arch := range archSet {
			arches = append(arches, arch)
		}
		sort.Strings(arches)
		result.Tags = append(result.Tags, Tag{Name: item.TagName, SizeBytes: size, LastUpdated: lastUpdated, Digest: digest, Architectures: arches})
	}
	return result, nil
}

func normalizeTime(raw string) string {
	raw = strings.TrimSpace(raw)
	for _, layout := range dateLayouts {
		if parsed, err := time.Parse(layout, raw); err == nil {
			return parsed.UTC().Format(time.RFC3339)
		}
	}
	return ""
}

func cleanText(raw string, maxRunes int) string {
	var b strings.Builder
	for _, r := range raw {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			b.WriteByte(' ')
		case unicode.IsControl(r):
			continue
		default:
			b.WriteRune(r)
		}
	}
	text := strings.Join(strings.Fields(b.String()), " ")
	if utf8.RuneCountInString(text) > maxRunes {
		runes := []rune(text)
		text = strings.TrimSpace(string(runes[:maxRunes])) + "…"
	}
	return text
}

func maxInt64(v, floor int64) int64 {
	if v < floor {
		return floor
	}
	return v
}
