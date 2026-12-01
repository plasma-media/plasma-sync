package server

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// Read the router AST, rather than maintaining a second hand-written route list.
// The root fallback is deliberately excluded: it is not an API operation.
func TestOpenAPIRouterParity(t *testing.T) {
	source, err := parser.ParseFile(token.NewFileSet(), "api.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	actual := map[string]map[string]bool{}
	ast.Inspect(source, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) != 2 {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "HandleFunc" {
			return true
		}
		literal, ok := call.Args[0].(*ast.BasicLit)
		if !ok {
			return true
		}
		path, _ := strconv.Unquote(literal.Value)
		if path == "/" {
			return true
		}
		methods := map[string]bool{}
		ast.Inspect(call.Args[1], func(n ast.Node) bool {
			kv, ok := n.(*ast.KeyValueExpr)
			if !ok {
				return true
			}
			key, ok := kv.Key.(*ast.SelectorExpr)
			if ok && strings.HasPrefix(key.Sel.Name, "Method") {
				methods[strings.ToLower(strings.TrimPrefix(key.Sel.Name, "Method"))] = true
			}
			return true
		})
		if methods["get"] {
			methods["head"] = true
		}
		actual[path] = methods
		return true
	})
	data, err := os.ReadFile("../../docs/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var spec struct {
		OpenAPI string                                `json:"openapi"`
		Paths   map[string]map[string]json.RawMessage `json:"paths"`
	}
	// JSON is a YAML 1.2 subset; this keeps the contract test dependency-free.
	if err = json.Unmarshal(data, &spec); err != nil {
		t.Fatal(err)
	}
	if spec.OpenAPI != "3.1.0" {
		t.Fatalf("unexpected version %s", spec.OpenAPI)
	}
	documented := map[string]map[string]bool{}
	for path, item := range spec.Paths {
		documented[path] = map[string]bool{}
		for method := range item {
			if strings.Contains(" get head post put delete patch options trace ", " "+method+" ") {
				documented[path][method] = true
			}
		}
	}
	if len(actual) == 0 || !reflect.DeepEqual(actual, documented) {
		t.Fatalf("router: %v\nOpenAPI: %v", actual, documented)
	}
}
