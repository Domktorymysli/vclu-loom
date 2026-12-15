package main

import (
	"encoding/xml"
	"fmt"
	"os"
	"strings"
)

// node is any XML element; used for access, quality, conformance and constraints.
type node struct {
	XMLName xml.Name
	Attrs   []xml.Attr `xml:",any,attr"`
	Nodes   []node     `xml:",any"`
}

func (n node) attr(name string) string {
	for _, a := range n.Attrs {
		if a.Name.Local == name {
			return a.Value
		}
	}
	return ""
}

type xCluster struct {
	ID         string       `xml:"id,attr"`
	Name       string       `xml:"name,attr"`
	Revision   string       `xml:"revision,attr"`
	ClusterIDs []xClusterID `xml:"clusterIds>clusterId"`
	Class      node         `xml:"classification"`
	Features   []xFeature   `xml:"features>feature"`
	Enums      []xEnum      `xml:"dataTypes>enum"`
	Bitmaps    []xBitmap    `xml:"dataTypes>bitmap"`
	Structs    []xStruct    `xml:"dataTypes>struct"`
	Attributes []xAttribute `xml:"attributes>attribute"`
	Commands   []xCommand   `xml:"commands>command"`
	Events     []xEvent     `xml:"events>event"`
}

type xEvent struct {
	ID       string   `xml:"id,attr"`
	Name     string   `xml:"name,attr"`
	Priority string   `xml:"priority,attr"`
	Access   *node    `xml:"access"`
	Fields   []xField `xml:"field"`
	Rest     []node   `xml:",any"`
}

type xClusterID struct {
	ID   string `xml:"id,attr"`
	Name string `xml:"name,attr"`
}

type xFeature struct {
	Bit  string `xml:"bit,attr"`
	Code string `xml:"code,attr"`
	Name string `xml:"name,attr"`
	Rest []node `xml:",any"`
}

type xEnum struct {
	Name  string `xml:"name,attr"`
	Items []struct {
		Value string `xml:"value,attr"`
		Name  string `xml:"name,attr"`
	} `xml:"item"`
}

type xBitmap struct {
	Name   string `xml:"name,attr"`
	Fields []struct {
		Name string `xml:"name,attr"`
		Bit  string `xml:"bit,attr"`
		From string `xml:"from,attr"`
		To   string `xml:"to,attr"`
	} `xml:"bitfield"`
}

type xStruct struct {
	Name   string   `xml:"name,attr"`
	Fields []xField `xml:"field"`
	Access *node    `xml:"access"`
}

type xField struct {
	ID      string  `xml:"id,attr"`
	Name    string  `xml:"name,attr"`
	Type    string  `xml:"type,attr"`
	Entry   *xEntry `xml:"entry"`
	Quality *node   `xml:"quality"`
	Access  *node   `xml:"access"`
	Rest    []node  `xml:",any"`
}

type xEntry struct {
	Type string `xml:"type,attr"`
}

type xAttribute struct {
	ID      string  `xml:"id,attr"`
	Name    string  `xml:"name,attr"`
	Type    string  `xml:"type,attr"`
	Default string  `xml:"default,attr"`
	Entry   *xEntry `xml:"entry"`
	Access  *node   `xml:"access"`
	Quality *node   `xml:"quality"`
	Rest    []node  `xml:",any"`
}

type xCommand struct {
	ID        string   `xml:"id,attr"`
	Name      string   `xml:"name,attr"`
	Direction string   `xml:"direction,attr"`
	Response  string   `xml:"response,attr"`
	Access    *node    `xml:"access"`
	Fields    []xField `xml:"field"`
	Rest      []node   `xml:",any"`
}

func parseCluster(path string) (*xCluster, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c xCluster
	if err := xml.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &c, nil
}

// conformance renders the first *Conform child in the spec's short notation, e.g. "[LT]", "!OFFONLY".
func conformance(nodes []node) string {
	for _, n := range nodes {
		if strings.HasSuffix(n.XMLName.Local, "Conform") {
			return conf(n)
		}
	}
	return ""
}

func conf(n node) string {
	inner := func() string {
		var parts []string
		for _, c := range n.Nodes {
			parts = append(parts, expr(c))
		}
		return strings.Join(parts, ", ")
	}
	switch n.XMLName.Local {
	case "mandatoryConform":
		if len(n.Nodes) == 0 {
			return "M"
		}
		return inner()
	case "optionalConform":
		s := "O"
		if len(n.Nodes) > 0 {
			s = "[" + inner() + "]"
		}
		if ch := n.attr("choice"); ch != "" {
			s += "." + ch
			if n.attr("more") == "true" {
				s += "+"
			}
		}
		return s
	case "provisionalConform":
		return "P"
	case "deprecateConform":
		return "D"
	case "disallowConform":
		return "X"
	case "describedConform":
		return "desc"
	case "otherwiseConform":
		var parts []string
		for _, c := range n.Nodes {
			parts = append(parts, conf(c))
		}
		return strings.Join(parts, ", ")
	}
	return "<" + n.XMLName.Local + ">"
}

func expr(n node) string {
	join := func(sep string) string {
		var parts []string
		for _, c := range n.Nodes {
			parts = append(parts, expr(c))
		}
		return "(" + strings.Join(parts, sep) + ")"
	}
	switch n.XMLName.Local {
	case "feature", "attribute", "command", "condition", "event":
		return n.attr("name")
	case "notTerm":
		if len(n.Nodes) == 1 {
			return "!" + expr(n.Nodes[0])
		}
	case "andTerm":
		return join(" & ")
	case "orTerm":
		return join(" | ")
	case "xorTerm":
		return join(" ^ ")
	}
	return "<" + n.XMLName.Local + ">"
}

// rawAttrs renders an element's attributes as "k=v k=v" in document order.
func rawAttrs(n *node) string {
	if n == nil {
		return ""
	}
	var parts []string
	for _, a := range n.Attrs {
		parts = append(parts, a.Name.Local+"="+a.Value)
	}
	return strings.Join(parts, " ")
}
