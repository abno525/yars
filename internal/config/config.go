// Package config loads .yars/config.yaml and .yars/users.yaml from a data repo.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net"
	"net/mail"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"gopkg.in/yaml.v3"

	"github.com/abno525/yars/internal/cvss"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/logs"
)

// The workflows a data folder can be set up with (yars init). The standard
// one has roles and review (draft → verification → complete → reported);
// the simple one has neither (draft → complete → reported).
const (
	WorkflowStandard = "standard"
	WorkflowSimple   = "simple"
)

type Config struct {
	// Workflow is the workflow yars init set up: WorkflowSimple, or ""
	// (also WorkflowStandard) for the standard one. It is fixed after init;
	// the standard workflow writes no key.
	Workflow    string   `yaml:"workflow,omitempty"`
	Severities  []string `yaml:"severities"`
	Sections    []string `yaml:"sections"`
	DetailsRows []string `yaml:"details_rows"`
	// ReportSections are the engagement's report-level sections (executive
	// summary, scope, …), stored as report/<slug>.md in the engagement.
	ReportSections []string `yaml:"report_sections"`
	// Appendices are the report sections that print after the findings.
	Appendices []string   `yaml:"appendices"`
	CVSS       CVSSConfig `yaml:"cvss"`
	AI         AIConfig   `yaml:"ai"`
	// BaseURL is the server's address as people open it (links in webhooks
	// and email); "" = links are paths only.
	BaseURL string       `yaml:"base_url"`
	SMTP    SMTPConfig   `yaml:"smtp"`
	Checks  ChecksConfig `yaml:"checks"`
	// Attachments bounds the files kept outside git (evidence).
	Attachments AttachmentsConfig `yaml:"attachments"`
	Log         LogConfig         `yaml:"log,omitempty"`
}

// LogConfig shapes the service log of yars serve (stderr). Both keys are
// read when the server starts; a config.yaml saved later changes neither until
// the next start.
type LogConfig struct {
	Level  string `yaml:"level,omitempty"`  // debug | info | warn | error ("" = info)
	Format string `yaml:"format,omitempty"` // text | json ("" = text)
}

// ChecksConfig bounds the stored check runs (Check, start_check, the run
// after Fix with AI): MaxRunning run at once, the others wait in a queue.
type ChecksConfig struct {
	MaxRunning int `yaml:"max_running"` // at least 1
}

// DefaultMaxRunning is checks.max_running when config.yaml sets none.
const DefaultMaxRunning = 4

// AttachmentsConfig bounds the files kept outside git (PDF, pcap, ZIP, video
// and text over 10 MB). A lower limit leaves the stored files as they are.
type AttachmentsConfig struct {
	EvidenceMaxMB int `yaml:"evidence_max_mb"` // 10 to 2048
}

// DefaultEvidenceMaxMB is attachments.evidence_max_mb when config.yaml sets
// none.
const DefaultEvidenceMaxMB = 200

// SMTPConfig sends notification email. The password is read from the
// environment variable named by PasswordEnv and never stored in the repo.
type SMTPConfig struct {
	Host        string `yaml:"host"`
	Port        int    `yaml:"port"` // default 25
	From        string `yaml:"from"`
	Username    string `yaml:"username"`
	PasswordEnv string `yaml:"password_env"`
	// PlainLocalRelay sends without TLS, to a relay on this machine only
	// (Host is a loopback name or address). Otherwise TLS is required: port
	// 465 is TLS from the start, any other port needs STARTTLS.
	PlainLocalRelay bool `yaml:"plain_local_relay,omitempty"`
	// LinkOnly: a mail carries the event and a link to the page, nothing of
	// the engagement, the finding or what was written.
	LinkOnly bool `yaml:"link_only,omitempty"`
}

// Loopback reports whether host names this machine: localhost, an address
// of 127.0.0.0/8 or ::1 (in brackets or not).
func Loopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(strings.TrimSuffix(strings.TrimPrefix(host, "["), "]"))
	return ip != nil && ip.IsLoopback()
}

// SecureURL reports whether a key may be sent to address: https, or plain http
// to this machine only (a tunnel, a local model).
func SecureURL(address string) bool {
	u, err := url.Parse(address)
	if err != nil || u.Hostname() == "" {
		return false
	}
	return u.Scheme == "https" || (u.Scheme == "http" && Loopback(u.Hostname()))
}

// Configured reports whether email can be sent.
func (s SMTPConfig) Configured() bool { return s.Host != "" && s.From != "" }

// MailOn reports whether notification email is sent: SMTP is configured and
// base_url is set. Without base_url a mail's link would be a bare path
// (/e/demo/f/005), so no mail goes out and the settings offer no Email
// column. The mailer, the settings and the start line all ask here.
func (c Config) MailOn() bool { return c.SMTP.Configured() && c.BaseURL != "" }

// AIOff is the provider that Admin › AI saves for Off.
const AIOff = "off"

// AIConfig selects the LLM used by AI rules. The key itself is read from the
// environment variable named by APIKeyEnv and never stored in the repo.
type AIConfig struct {
	Provider  string `yaml:"provider"` // openai (also LiteLLM / OpenAI-compatible) | anthropic
	BaseURL   string `yaml:"base_url"`
	Model     string `yaml:"model"`
	APIKeyEnv string `yaml:"api_key_env"`
}

type CVSSConfig struct {
	Version string `yaml:"version"`
	// Standard is the team's usual value per base metric; a finding value
	// differing from it is "non-standard" and needs a written reason. A
	// value at the standard may have one too.
	Standard map[string]string `yaml:"standard"`
}

// Simple reports whether the data folder runs the simple workflow.
func (c Config) Simple() bool { return c.Workflow == WorkflowSimple }

// Appendix reports whether the report section name prints after the findings.
func (c Config) Appendix(name string) bool { return slices.Contains(c.Appendices, name) }

// NonStandard reports whether v's value for metric key differs from the
// configured standard. A metric without a standard or without a value is never
// non-standard, nor is one of a vector of another version than the team's:
// the standards are of that version.
func (c Config) NonStandard(v cvss.Vector, key string) bool {
	std, ok := c.CVSS.StandardOf(v.Version())[key]
	return ok && v[key] != "" && v[key] != std
}

// StandardOf is the standard of each metric for a vector of version: the
// team's for the version it scores in, nil for another.
func (c CVSSConfig) StandardOf(version string) map[string]string {
	if version != c.Version {
		return nil
	}
	return c.Standard
}

// DefaultStandard is the usual value of the metrics of version that a
// config.yaml does not set, a map of the caller's own; empty for a version
// that is none. It has no value for C, I and A (4.0: those of either system):
// nearly every finding has an impact, and a reason for each would say what the
// text says. A config.yaml written by yars init or Admin › Structure of 1.0
// names all eight and keeps them; one written by hand has only those of the
// three it names.
func DefaultStandard(version string) map[string]string {
	switch version {
	case cvss.V31:
		return map[string]string{"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U"}
	case cvss.V40:
		return map[string]string{"AV": "N", "AC": "L", "AT": "N", "PR": "N", "UI": "N"}
	}
	return map[string]string{}
}

// RatingSeverities are the severity names CVSS ratings map to.
var RatingSeverities = []string{"critical", "high", "medium", "low", "info"}

// CheckCVSSVersion accepts one of cvss.Versions.
func CheckCVSSVersion(version string) error {
	vs := cvss.Versions()
	if slices.Contains(vs, version) {
		return nil
	}
	return fmt.Errorf("cvss.version %q is not supported (%s)", version, strings.Join(vs, " or "))
}

// CheckStandard accepts usual values that are of metrics of c's version. All
// the metrics it lacks are in one message: a config.yaml moved to the other
// version by hand has several.
func (c CVSSConfig) CheckStandard() error {
	keys := slices.Sorted(maps.Keys(c.Standard))
	var foreign []string
	for _, k := range keys {
		if _, ok := cvss.MetricOf(c.Version, k); !ok {
			foreign = append(foreign, k)
		}
	}
	switch len(foreign) {
	case 0:
	case 1:
		return fmt.Errorf("cvss.standard %s: not a CVSS %s metric; remove it", foreign[0], c.Version)
	default:
		return fmt.Errorf("cvss.standard %s: not CVSS %s metrics; remove them", strings.Join(foreign, ", "), c.Version)
	}
	for _, k := range keys {
		if v := c.Standard[k]; !cvss.Valid(c.Version, k, v) {
			return fmt.Errorf("cvss.standard %s: invalid value %q", k, v)
		}
	}
	return nil
}

func validate(c *Config) error {
	if w := c.Workflow; w != "" && w != WorkflowStandard && w != WorkflowSimple {
		return fmt.Errorf("config: workflow %q must be standard or simple", w)
	}
	var missing []string
	for _, r := range RatingSeverities {
		if !slices.Contains(c.Severities, r) {
			missing = append(missing, r)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("config: severities must include the CVSS ratings; missing %s", strings.Join(missing, ", "))
	}
	if err := CheckCVSSVersion(c.CVSS.Version); err != nil {
		return fmt.Errorf("config: %w", err)
	}
	if p := c.AI.Provider; p != "" && p != "openai" && p != "anthropic" {
		return fmt.Errorf("config: ai.provider %q must be openai or anthropic", p)
	}
	if b := c.AI.BaseURL; b != "" {
		if !SecureURL(b) {
			return fmt.Errorf("config: ai.base_url %q must use https (plain http only for localhost)", b)
		}
	}
	if err := envName("ai.api_key_env", c.AI.APIKeyEnv, "YARS_AI_KEY"); err != nil {
		return err
	}
	if err := envName("smtp.password_env", c.SMTP.PasswordEnv, "YARS_SMTP_PASSWORD"); err != nil {
		return err
	}
	if b := c.BaseURL; b != "" {
		u, err := url.Parse(b)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return fmt.Errorf("config: base_url %q must be an http(s) address", b)
		}
		c.BaseURL = strings.TrimRight(b, "/")
	}
	if p := smtpProblem(c.SMTP); p != "" {
		return errors.New("config: " + p)
	}
	if c.SMTP.Port == 0 {
		c.SMTP.Port = 25
	}
	if _, ok := logs.ParseLevel(c.Log.Level); !ok {
		return fmt.Errorf("config: log.level %q must be debug, info, warn or error", c.Log.Level)
	}
	if !logs.ValidFormat(c.Log.Format) {
		return fmt.Errorf("config: log.format %q must be text or json", c.Log.Format)
	}
	if n := c.Checks.MaxRunning; n < 1 {
		return fmt.Errorf("config: checks.max_running %d must be at least 1", n)
	}
	if n := c.Attachments.EvidenceMaxMB; n < 10 || n > 2048 {
		return fmt.Errorf("config: attachments.evidence_max_mb %d must be between 10 and 2048", n)
	}
	if err := c.CVSS.CheckStandard(); err != nil {
		return fmt.Errorf("config: %w", err)
	}
	return nil
}

// EnvPrefix starts every environment variable config.yaml may name. The
// value of such a variable is sent out (the AI key to ai.base_url, the mail
// password to smtp.host), and config.yaml sets both ends: without the prefix
// it could send any variable of the server's environment.
const EnvPrefix = "YARS_"

// envName refuses a variable name that is not EnvPrefix followed by capital
// letters, digits and underscores ("" is no variable). The message says the
// whole fix: a config.yaml edited in place is put back at the next start, so
// the change is committed in the data folder.
func envName(key, name, example string) error {
	if name == "" {
		return nil
	}
	rest, ok := strings.CutPrefix(name, EnvPrefix)
	plain := strings.Trim(name, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_") == ""
	if ok && rest != "" && plain {
		return nil
	}
	if plain && !ok {
		example = EnvPrefix + name
	}
	return fmt.Errorf("config: %s %q must start with %s: name the variable %s in the server's environment, set %s: %s in .yars/config.yaml in the data folder and commit it there (git -C <data folder> commit .yars/config.yaml)",
		key, name, EnvPrefix, example, key, example)
}

type User struct {
	Username     string `yaml:"username"`
	Email        string `yaml:"email,omitempty"`
	Role         string `yaml:"role"`
	PasswordHash string `yaml:"password_hash"`
	// IsAdmin opens the admin pages; it is separate from the role, which
	// keeps the workflow powers.
	IsAdmin bool `yaml:"is_admin,omitempty"`
	// Disabled accounts can't log in; their sessions and tokens stop working.
	Disabled bool `yaml:"disabled,omitempty"`
	// Theme is the account's chosen theme: "light", "dark" or "" (system).
	Theme string `yaml:"theme,omitempty"`
	// Created is when the account was added (RFC 3339; from the database).
	Created string `yaml:"-"`
	// MustChange: the password is a temporary one an admin gave (Add user,
	// Reset password); the user sets a new one before anything else.
	MustChange bool `yaml:"-"`
	// MCP: an account for an assistant. It has no password and never logs in;
	// what it does comes through its tokens, which an admin makes.
	MCP bool `yaml:"-"`
	// KeysOff: the account switched the keyboard shortcuts off (Settings ›
	// Preferences); Ctrl+S, Ctrl+Enter, Ctrl+K and Esc still work, as does
	// the Redact dialog's own Ctrl+Z.
	KeysOff bool `yaml:"-"`
	// TwoFactor: a login asks for a code after the password (Settings ›
	// Two-factor login). Read from the database, never written with the
	// account.
	TwoFactor bool `yaml:"-"`
	// Token is the number of the API token a write comes through (an MCP
	// call), for the length of that call; 0 for a person's own action. The
	// commit's trailer, the chat row and the audit row name it.
	Token int64 `yaml:"-"`
	// Opened is the status the finding had when the editor a Save comes from
	// was opened, for the length of that request; "" when nobody says it.
	Opened string `yaml:"-"`
	// EngRole is the role on the team of the engagement the account acts in:
	// "", "reviewer" or "director" (a lead). It counts in that engagement only
	// and opens no other: Store.In sets it for one call, nothing keeps it.
	EngRole string `yaml:"-"`
}

// GitAuthor is the account's git identity, with the token a write comes
// through.
func (u User) GitAuthor() gitrepo.Author {
	email := u.Email
	if email == "" {
		email = u.Username + "@yars.local"
	}
	return gitrepo.Author{Name: u.Username, Email: email, Token: u.Token}
}

// MaxUsername is the longest name a new account gets, in characters. An account
// from before there was a limit keeps its name.
const MaxUsername = 64

// LongName reports whether name is longer than a new account's can be.
func LongName(name string) bool { return utf8.RuneCountInString(name) > MaxUsername }

// CutName is a name somebody typed, for a list or a log: one that is too long
// ends in "…" after MaxUsername characters.
func CutName(name string) string {
	n := 0
	for i := range name {
		if n == MaxUsername {
			return name[:i] + "…"
		}
		n++
	}
	return name
}

// Roles in increasing power; each role can do everything the ones before it can.
var Roles = []string{"pentester", "reviewer", "director"}

func Default() Config {
	return Config{
		Severities:     []string{"critical", "high", "medium", "low", "info"},
		Sections:       []string{"Description", "Impact", "Steps to Reproduce", "Remediation", "References"},
		DetailsRows:    []string{"Location", "Cause", "Result", "Attack condition", "Business impact"},
		ReportSections: []string{"Executive summary", "Scope", "Methodology", "Limitations"},
		CVSS:           CVSSConfig{Version: cvss.V31, Standard: DefaultStandard(cvss.V31)},
		SMTP:           SMTPConfig{Port: 25},
		Checks:         ChecksConfig{MaxRunning: DefaultMaxRunning},
		Attachments:    AttachmentsConfig{EvidenceMaxMB: DefaultEvidenceMaxMB},
	}
}

func ConfigPath(dataDir string) string { return filepath.Join(dataDir, ".yars", "config.yaml") }
func UsersPath(dataDir string) string  { return filepath.Join(dataDir, ".yars", "users.yaml") }

func Load(dataDir string) (Config, error) {
	b, err := os.ReadFile(ConfigPath(dataDir))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return Config{}, err
	}
	return Parse(b)
}

// Parse reads a config.yaml (nil or empty: all defaults) and validates it
// as Load does.
func Parse(b []byte) (Config, error) {
	// set before the YAML: only a number written there replaces it, so an
	// explicit 0 is refused rather than taken for unset
	c := Config{Checks: ChecksConfig{MaxRunning: DefaultMaxRunning}, Attachments: AttachmentsConfig{EvidenceMaxMB: DefaultEvidenceMaxMB}}
	// a key the file has and Config lacks is refused: a typo (base-url) would
	// read as "not set" without a word. A file without a document (empty,
	// comments only) ends the decoder at once and is all defaults.
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil && !errors.Is(err, io.EOF) {
		return c, unknownKeys(err)
	}
	d := Default()
	if len(c.Severities) == 0 {
		c.Severities = d.Severities
	}
	if len(c.Sections) == 0 {
		c.Sections = d.Sections
	}
	if len(c.DetailsRows) == 0 {
		c.DetailsRows = d.DetailsRows
	}
	if len(c.ReportSections) == 0 {
		c.ReportSections = d.ReportSections
	}
	if c.CVSS.Version == "" {
		c.CVSS.Version = d.CVSS.Version
	}
	std := DefaultStandard(c.CVSS.Version)
	for k, v := range c.CVSS.Standard {
		k, v = strings.ToUpper(k), strings.ToUpper(v)
		if v == "-" {
			delete(std, k)
		} else {
			std[k] = v
		}
	}
	c.CVSS.Standard = std
	return c, validate(&c)
}

// unknownField is yaml's complaint about a key the struct lacks.
var unknownField = regexp.MustCompile(`^line (\d+): field (.+) not found in type \S+$`)

// unknownKeys rewords the decoder's error for keys Config does not have:
// the key and its line, not a Go type, and the whole fix, as envName says
// it (an edit that is not committed is put back at the next start). Any other
// error is returned as it is.
func unknownKeys(err error) error {
	var te *yaml.TypeError
	if !errors.As(err, &te) {
		return err
	}
	var keys []string
	for _, e := range te.Errors {
		m := unknownField.FindStringSubmatch(e)
		if m == nil {
			return err
		}
		keys = append(keys, fmt.Sprintf("unknown key %q (line %s)", m[2], m[1]))
	}
	return fmt.Errorf("config: %s: correct or remove it in .yars/config.yaml in the data folder and commit it there (git -C <data folder> commit .yars/config.yaml)",
		strings.Join(keys, ", "))
}

// smtpProblem checks the values of the smtp block that are set ("" = fine).
// The host is joined with the port and the sender is the envelope's as well
// as the From header's, so each is one plain value: a line break or a name
// in front would be a command or a header of its own.
func smtpProblem(s SMTPConfig) string {
	plain := func(v string) bool {
		return !strings.ContainsFunc(v, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) })
	}
	if s.Port < 0 || s.Port > 65535 {
		return fmt.Sprintf("smtp.port %d must be between 1 and 65535", s.Port)
	}
	if f := s.From; f != "" {
		if !ValidEmail(f) || !plain(f) {
			return fmt.Sprintf("smtp.from %q must be an address alone, such as yars@example.com", f)
		}
	}
	if h := s.Host; h != "" {
		name, _, err := net.SplitHostPort(h + ":25")
		bare := strings.HasPrefix(h, "[") || name == h // an IPv6 address stands in [ ]
		if err != nil || name == "" || !bare || !plain(h) || strings.ContainsAny(h, "/\\@") {
			return fmt.Sprintf("smtp.host %q must be a host name or an address alone, such as mail.example.com; the port is smtp.port", h)
		}
	}
	if s.PlainLocalRelay && !Loopback(s.Host) {
		return fmt.Sprintf("smtp.plain_local_relay sends mail without TLS and is for a relay on this machine only: smtp.host %q must be localhost or a loopback address (127.0.0.1, [::1]); remove the key to send with TLS", s.Host)
	}
	return ""
}

func LoadUsers(dataDir string) ([]User, error) {
	b, err := os.ReadFile(UsersPath(dataDir))
	if errors.Is(err, fs.ErrNotExist) {
		return []User{}, nil
	}
	if err != nil {
		return nil, err
	}
	users := []User{}
	if err := yaml.Unmarshal(b, &users); err != nil {
		return nil, err
	}
	for _, u := range users {
		if !ValidRole(u.Role) {
			return nil, fmt.Errorf("%s: user %s has unknown role %q (roles: %s); edit the file and set one of them",
				UsersPath(dataDir), u.Username, u.Role, strings.Join(Roles, ", "))
		}
	}
	return users, nil
}

func SaveUsers(dataDir string, users []User) error {
	if err := os.MkdirAll(filepath.Dir(UsersPath(dataDir)), 0o700); err != nil {
		return err
	}
	b, err := yaml.Marshal(users)
	if err != nil {
		return err
	}
	return os.WriteFile(UsersPath(dataDir), b, 0o600)
}

// ValidEmail reports whether s is one email address alone: no name in front,
// no second address. "" is none; an account may do without.
func ValidEmail(s string) bool {
	a, err := mail.ParseAddress(s)
	return err == nil && a.Address == s
}

func ValidRole(r string) bool {
	for _, x := range Roles {
		if x == r {
			return true
		}
	}
	return false
}
