package scan

import (
	"encoding/xml"
	"slices"
	"strings"

	"github.com/abno525/yars/internal/finding"
)

const (
	nmapRoot = "nmaprun"

	maxNote = 2000 // bytes of an asset's note, as a finding takes them
)

// nmapHosts are the names of the host being read: the one that was scanned,
// the one its address has in DNS, and its IP address.
type nmapHosts struct{ user, dns, ip string }

// nmapPort is the port being read.
type nmapPort struct {
	protocol, port, state                    string
	service, product, version, extra, tunnel string
}

// nmapFile reads what nmap -oX writes: nmaprun, host, ports, port. An open
// port is an issue, the same one on every host with the same service.
// Everything it needs is in attributes; scripts and their output are passed
// over.
type nmapFile struct {
	issueList
	host nmapHosts
	item *nmapPort
}

func (f *nmapFile) start(path []string, t xml.StartElement) string {
	name := t.Name.Local
	at := func(names ...string) bool { return slices.Equal(path, names) }
	switch {
	case name == "host" && at(nmapRoot):
		f.host = nmapHosts{}
	case name == "address" && at(nmapRoot, "host"):
		if attr(t, "addrtype") != "mac" && f.host.ip == "" {
			f.host.ip = assetHost(attr(t, "addr"))
		}
	case name == "hostname" && at(nmapRoot, "host", "hostnames"):
		to := &f.host.dns
		if attr(t, "type") == "user" {
			to = &f.host.user
		}
		if *to == "" {
			*to = assetHost(attr(t, "name"))
		}
	case name == "port" && at(nmapRoot, "host", "ports"):
		f.item = &nmapPort{protocol: attr(t, "protocol"), port: port(attr(t, "portid"))}
	case f.item != nil && len(path) == 4 && name == "state":
		f.item.state = attr(t, "state")
	case f.item != nil && len(path) == 4 && name == "service":
		it := f.item
		it.service, it.product, it.version = attr(t, "name"), attr(t, "product"), attr(t, "version")
		it.extra, it.tunnel = attr(t, "extrainfo"), attr(t, "tunnel")
	}
	return ""
}

func (f *nmapFile) value(string, value) {}

func (f *nmapFile) end(path []string) error {
	if f.item == nil || len(path) != 3 {
		return nil
	}
	it := f.item
	f.item = nil
	return f.add(it)
}

func (f *nmapFile) result() (Result, error) { return f.list("nmap") }

// add puts one port to its issue. One that is not open for sure
// ("open|filtered"), one of an IP protocol and one of a host without a name
// are passed over.
func (f *nmapFile) add(it *nmapPort) error {
	a := f.host.asset()
	if a.Host == "" || it.port == "" || it.state != "open" || !slices.Contains([]string{"tcp", "udp", "sctp"}, it.protocol) {
		return nil
	}
	a.Port = it.port
	key := it.port + "/" + it.protocol
	title := "Open port " + key
	if s := it.name(); s != "" {
		title += " (" + s + ")"
		key += " " + s
	}
	i, err := f.put(entry{key: key, title: title, severity: "info",
		evidence: func() string { return evidence(place(a), Code(it.software())) }})
	if err != nil {
		return err
	}
	if n, there := f.seen[i][a.Key()]; there {
		return f.note(&f.issues[i].Assets[n], a.Note)
	}
	return f.asset(i, a)
}

// note adds another address to the note of a host that is there: one name can
// be scanned at each of its addresses. What a finding would not take any more
// is left out.
func (f *nmapFile) note(a *finding.Asset, more string) error {
	if more == "" || slices.Contains(strings.Split(a.Note, "; "), more) {
		return nil
	}
	if a.Note != "" {
		more = "; " + more
	}
	if len(a.Note)+len(more) > maxNote {
		return nil
	}
	a.Note += more
	return f.keep(more)
}

// asset is the host as it was named to nmap, else its address, with the other
// name as the note. The name an address has in DNS is the choice of who owns
// the address, so it stands for the host only when there is nothing else.
func (h nmapHosts) asset() finding.Asset {
	a := finding.Asset{Host: h.user, Note: h.ip}
	if a.Host == "" {
		a = finding.Asset{Host: h.ip, Note: h.dns}
	}
	if a.Host == "" {
		a = finding.Asset{Host: h.dns}
	}
	if a.Note == a.Host {
		a.Note = ""
	}
	return a
}

// name is the service as nmap prints it: "http", "ssl/http" inside TLS. It is
// as long as in the file: the key of a cut one could be another's.
func (it *nmapPort) name() string {
	name, tunnel := strings.TrimSpace(clean(it.service)), strings.TrimSpace(clean(it.tunnel))
	if name != "" && tunnel != "" {
		return tunnel + "/" + name
	}
	return name
}

// software is what answered on the port, as nmap prints it: "OpenSSH 8.9p1
// (protocol 2.0)".
func (it *nmapPort) software() string {
	s := strings.TrimSpace(it.product + " " + it.version)
	if s != "" && it.extra != "" {
		s += " (" + it.extra + ")"
	}
	return s
}
