package compose

import (
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	maxAliasExpansions = 80
	maxYAMLDepth       = 100
)

// orderedMap preserves YAML declaration order (used for stable summaries and error selection).
type orderedMap struct {
	keys   []string
	values map[string]any
}

func newOrderedMap() *orderedMap {
	return &orderedMap{values: map[string]any{}}
}

func (m *orderedMap) set(key string, value any) {
	if _, exists := m.values[key]; !exists {
		m.keys = append(m.keys, key)
	}
	m.values[key] = value
}

func (m *orderedMap) get(key string) (any, bool) {
	value, ok := m.values[key]
	return value, ok
}

func (m *orderedMap) has(key string) bool {
	_, ok := m.values[key]
	return ok
}

func (m *orderedMap) len() int { return len(m.keys) }

type yamlConvertState struct {
	expansions int
	active     map[*yaml.Node]bool
}

func yamlFailure(message string) error {
	return errors.New("Compose YAML 解析失败：" + message)
}

func shortYAMLError(err error) string {
	text := err.Error()
	// yaml.v3 errors are single-line; keep the first line and bound the length.
	if idx := strings.IndexByte(text, '\n'); idx >= 0 {
		text = text[:idx]
	}
	runes := []rune(text)
	if len(runes) > 180 {
		text = string(runes[:180]) + "…"
	}
	return text
}

// parseYAMLDocument strictly parses a single YAML document into orderedMap / []any /
// scalar values. Duplicate keys, unsupported tags, multi-document input and excessive
// alias expansion are rejected.
func parseYAMLDocument(text string) (any, error) {
	decoder := yaml.NewDecoder(strings.NewReader(text))
	var document yaml.Node
	if err := decoder.Decode(&document); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, nil
		}
		return nil, yamlFailure(shortYAMLError(err))
	}
	var extra yaml.Node
	if err := decoder.Decode(&extra); err == nil {
		return nil, yamlFailure("仅支持单个 YAML 文档")
	} else if !errors.Is(err, io.EOF) {
		return nil, yamlFailure(shortYAMLError(err))
	}
	if document.Kind != yaml.DocumentNode || len(document.Content) == 0 {
		return nil, nil
	}
	state := &yamlConvertState{active: map[*yaml.Node]bool{}}
	value, err := state.convert(document.Content[0], 0)
	if err != nil {
		return nil, err
	}
	return value, nil
}

func (s *yamlConvertState) convert(node *yaml.Node, depth int) (any, error) {
	if node == nil {
		return nil, nil
	}
	if depth > maxYAMLDepth {
		return nil, errors.New("Compose YAML 别名或结构过于复杂，无法安全解析。")
	}
	switch node.Kind {
	case yaml.AliasNode:
		target := node.Alias
		if target == nil {
			return nil, yamlFailure("存在无法解析的别名")
		}
		s.expansions++
		if s.expansions > maxAliasExpansions || s.active[target] {
			return nil, errors.New("Compose YAML 别名或结构过于复杂，无法安全解析。")
		}
		s.active[target] = true
		value, err := s.convert(target, depth+1)
		delete(s.active, target)
		return value, err
	case yaml.MappingNode:
		result := newOrderedMap()
		for index := 0; index+1 < len(node.Content); index += 2 {
			keyNode := node.Content[index]
			valueNode := node.Content[index+1]
			if keyNode.Kind == yaml.AliasNode && keyNode.Alias != nil {
				keyNode = keyNode.Alias
			}
			if keyNode.Kind != yaml.ScalarNode {
				return nil, yamlFailure("映射键必须是标量")
			}
			if keyNode.Tag == "!!merge" || keyNode.Value == "<<" {
				return nil, yamlFailure("不支持 YAML 合并键 <<")
			}
			key := keyNode.Value
			if result.has(key) {
				return nil, yamlFailure(fmt.Sprintf("映射中存在重复键 %s", key))
			}
			value, err := s.convert(valueNode, depth+1)
			if err != nil {
				return nil, err
			}
			result.set(key, value)
		}
		return result, nil
	case yaml.SequenceNode:
		result := make([]any, 0, len(node.Content))
		for _, item := range node.Content {
			value, err := s.convert(item, depth+1)
			if err != nil {
				return nil, err
			}
			result = append(result, value)
		}
		return result, nil
	case yaml.ScalarNode:
		return convertScalar(node)
	default:
		return nil, yamlFailure("不支持的 YAML 节点类型")
	}
}

func convertScalar(node *yaml.Node) (any, error) {
	tag := node.Tag
	if tag == "" || strings.HasPrefix(tag, "!<") {
		// Non-specific tags already resolved by yaml.v3's core schema.
		tag = node.ShortTag()
	}
	switch tag {
	case "!!str", "!!timestamp":
		return node.Value, nil
	case "!!null":
		return nil, nil
	case "!!bool":
		var value bool
		if err := node.Decode(&value); err != nil {
			return nil, yamlFailure("布尔值无效")
		}
		return value, nil
	case "!!int":
		var value int64
		if err := node.Decode(&value); err == nil {
			return value, nil
		}
		var unsigned uint64
		if err := node.Decode(&unsigned); err == nil {
			return int64(unsigned), nil
		}
		var floatValue float64
		if err := node.Decode(&floatValue); err == nil {
			return floatValue, nil
		}
		return nil, yamlFailure("整数格式无效")
	case "!!float":
		var value float64
		if err := node.Decode(&value); err != nil {
			return nil, yamlFailure("数字格式无效")
		}
		return value, nil
	default:
		if strings.HasPrefix(tag, "!") {
			return nil, yamlFailure("不支持的自定义类型标签 " + tag)
		}
		return node.Value, nil
	}
}

// scalarText renders a YAML scalar the way JavaScript template strings would.
func scalarText(value any) (string, bool) {
	switch v := value.(type) {
	case string:
		return v, true
	case bool:
		if v {
			return "true", true
		}
		return "false", true
	case int64:
		return strconv.FormatInt(v, 10), true
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64), true
	case nil:
		return "null", true
	default:
		return "", false
	}
}
