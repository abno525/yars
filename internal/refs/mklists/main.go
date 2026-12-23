// Command mklists makes the list of CWE names that package refs has built in.
// It reads the XML file of all weaknesses that MITRE publishes, unzipped, and
// is run in the repository's top folder:
//
//	go run ./internal/refs/mklists <cwec.xml>
package main

import (
	"bytes"
	"cmp"
	"encoding/csv"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
)

// out is the list, from the repository's top folder.
const out = "internal/refs/cwe.csv"

// leastRows is how many weaknesses MITRE's file has at least.
const leastRows = 900

type catalog struct {
	XMLName    xml.Name   `xml:"Weakness_Catalog"`
	Version    string     `xml:"Version,attr"`
	Date       string     `xml:"Date,attr"`
	Weaknesses []weakness `xml:"Weaknesses>Weakness"`
}

type weakness struct {
	ID     int    `xml:"ID,attr"`
	Name   string `xml:"Name,attr"`
	Status string `xml:"Status,attr"`
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: go run ./internal/refs/mklists <cwec.xml>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintln(os.Stderr, "mklists:", err)
		os.Exit(1)
	}
}

func run(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	b, err := list(f, leastRows)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return os.WriteFile(out, b, 0o644)
}

// list is the CSV of the catalog in r. least is how few rows are taken for a
// broken file.
func list(r io.Reader, least int) ([]byte, error) {
	var c catalog
	if err := xml.NewDecoder(r).Decode(&c); err != nil {
		return nil, err
	}
	if c.Version == "" || c.Date == "" {
		return nil, errors.New("the catalog has no version or date")
	}
	slices.SortStableFunc(c.Weaknesses, func(a, b weakness) int { return cmp.Compare(a.ID, b.ID) })
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "# CWE %s, %s\n", c.Version, c.Date)
	w := csv.NewWriter(&buf)
	rows, last := 0, 0
	for _, x := range c.Weaknesses {
		name := strings.Join(strings.Fields(x.Name), " ")
		switch {
		case x.ID < 1:
			return nil, errors.New("a weakness has no number")
		case x.ID == last:
			return nil, fmt.Errorf("CWE-%d is there twice", x.ID)
		case name == "":
			return nil, fmt.Errorf("CWE-%d has no name", x.ID)
		}
		last = x.ID
		if x.Status == "Deprecated" {
			continue
		}
		rows++
		if err := w.Write([]string{strconv.Itoa(x.ID), name}); err != nil {
			return nil, err
		}
	}
	if rows < least {
		return nil, fmt.Errorf("%d weaknesses, fewer than %d", rows, least)
	}
	w.Flush()
	return buf.Bytes(), w.Error()
}
