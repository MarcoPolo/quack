package main

import (
	"fmt"
	"html"
	"io"
	"io/fs"
	"log"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"

	"quack.marcopolo.io/h3"
)

const (
	gitRepo       = "quack.git"
	vanityDomain  = "quack.marcopolo.io"
	defaultGoRepo = "https://github.com/MarcoPolo/quack"
	challengePath = "/.well-known/acme-challenge/"

	vanityPage = `<!doctype html>
<html><head>
<meta name="go-import" content="` + vanityDomain + ` git %[1]s">
<meta name="go-source" content="` + vanityDomain + ` %[1]s %[1]s/tree/main{/dir} %[1]s/blob/main{/dir}/{file}#L{line}">
</head><body>go get ` + vanityDomain + `</body></html>
`
)

type site struct {
	static, git *os.Root
	domains     []string
	port        string
	goRepo      string
}

func hostname(authority string) string {
	if strings.Contains(authority, ":") {
		if host, _, err := net.SplitHostPort(authority); err == nil {
			return host
		}
	}
	return authority
}

func (s site) authority(host string) string {
	host = hostname(host)
	if len(s.domains) > 0 {
		host = normalizeDomain(host)
		if !slices.Contains(s.domains, host) {
			host = s.domains[0]
		}
	}
	if s.port != "443" {
		return net.JoinHostPort(strings.Trim(host, "[]"), s.port)
	}
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		return "[" + host + "]"
	}
	return host
}

func (s site) redirect(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, challengePath) {
		http.NotFound(w, r)
		return
	}
	target := *r.URL
	target.Scheme, target.Host = "https", s.authority(r.Host)
	http.Redirect(w, r, target.String(), http.StatusMovedPermanently)
}

func (s site) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	proto := r.Proto
	if r.ProtoMajor == 2 {
		proto = "HTTP/2"
	}
	reply := s.reply(r.Method, r.URL, r.Host, proto, r.RemoteAddr, false)
	for name, values := range reply.Header {
		w.Header()[name] = values
	}
	w.WriteHeader(reply.Status)
	if reply.Body != nil {
		defer reply.Body.Close()
		if r.Method != "HEAD" {
			io.Copy(w, reply.Body)
		}
	}
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(status int) {
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

func logHTTP(handler http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writer := &statusWriter{ResponseWriter: w, status: 200}
		handler.ServeHTTP(writer, r)
		log.Printf("%s %q %d %s %s", r.Method, r.URL.Path, writer.status, r.Proto, r.RemoteAddr)
	})
}

func (s site) reply(method string, target *url.URL, host, proto, remote string, earlyData bool) h3.Reply {
	reply := s.route(method, target, host, proto, earlyData)
	if reply.Status == 200 {
		reply.Header.Set("Alt-Svc", fmt.Sprintf(`h3=":%s"; ma=86400`, s.port))
	}
	requestPath := ""
	if target != nil {
		requestPath = target.Path
	}
	log.Printf("%s %q %d %s %s", method, requestPath, reply.Status, proto, remote)
	return reply
}

func (s site) route(method string, target *url.URL, host, proto string, earlyData bool) h3.Reply {
	if method != "GET" && method != "HEAD" {
		return h3.Reply{Status: 405, Header: http.Header{"Allow": {"GET, HEAD"}}}
	}
	missing := h3.Reply{Status: 404}
	if target == nil {
		return missing
	}
	goRepo := s.goRepo
	if goRepo == "" {
		goRepo = defaultGoRepo
	}
	if target.RawQuery != "" && strings.EqualFold(strings.TrimSuffix(hostname(host), "."), vanityDomain) {
		query := target.Query()
		if value := query.Get("go-get"); value == "1" || (value == "" && query.Has("go-get")) {
			page := fmt.Sprintf(vanityPage, html.EscapeString(goRepo))
			return ok("text/html; charset=utf-8", io.NopCloser(strings.NewReader(page)))
		}
	}
	repo, gitName, _ := strings.Cut(strings.TrimPrefix(target.Path, "/"), "/")
	switch {
	case target.Path == "/":
		early := ""
		if earlyData {
			early = "<p>this request arrived in 0-RTT.</p>\n"
		}
		page := fmt.Sprintf(`<!doctype html>
<html lang="en">
<meta charset="utf-8">
<title>quack</title>
<h1>quack</h1>
<p>A from-scratch Go QUIC and HTTP/3 stack. This page was served over %s.</p>
%s<pre>git clone %s</pre>
</html>
`, html.EscapeString(proto), early, html.EscapeString(goRepo))
		return ok("text/html; charset=utf-8", io.NopCloser(strings.NewReader(page)))
	case repo == gitRepo:
		if s.git != nil {
			return gitFile(s.git, gitName)
		}
	case strings.HasPrefix(target.Path, challengePath):
		return missing
	default:
		if s.static != nil {
			return staticFile(s.static, target.Path)
		}
	}
	return missing
}

var (
	looseObject = regexp.MustCompile(`^objects/[0-9a-f]{2}/([0-9a-f]{38}|[0-9a-f]{62})$`)
	packFile    = regexp.MustCompile(`^objects/pack/pack-([0-9a-f]{40}|[0-9a-f]{64})\.(pack|idx)$`)
)

func gitFile(root *os.Root, name string) h3.Reply {
	var contentType string
	switch {
	case name == "HEAD", name == "info/refs", name == "objects/info/packs", name == "objects/info/http-alternates":
		contentType = "text/plain; charset=utf-8"
	case looseObject.MatchString(name):
		contentType = "application/x-git-loose-object"
	case packFile.MatchString(name):
		contentType = "application/x-git-packed-objects"
		if strings.HasSuffix(name, ".idx") {
			contentType = "application/x-git-packed-objects-toc"
		}
	default:
		return h3.Reply{Status: 404}
	}
	return openFile(root, name, contentType)
}

func staticFile(root *os.Root, target string) h3.Reply {
	missing := h3.Reply{Status: 404}
	name := strings.TrimSuffix(strings.TrimPrefix(target, "/"), "/")
	if name == "." || !fs.ValidPath(name) || strings.Contains(name, "\\") {
		return missing
	}
	info, err := root.Stat(name)
	if err == nil && info.IsDir() {
		name = path.Join(name, "index.html")
	} else if err != nil || !info.Mode().IsRegular() || strings.HasSuffix(target, "/") {
		return missing
	}
	contentType := mime.TypeByExtension(path.Ext(name))
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	return openFile(root, name, contentType)
}

func openFile(root *os.Root, name, contentType string) h3.Reply {
	missing := h3.Reply{Status: 404}
	info, err := root.Stat(name)
	if err != nil || !info.Mode().IsRegular() {
		return missing
	}
	file, err := root.Open(name)
	if err != nil {
		return missing
	}
	info, err = file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		file.Close()
		return missing
	}
	return ok(contentType, file)
}

func ok(contentType string, body io.ReadCloser) h3.Reply {
	return h3.Reply{Status: 200, Header: http.Header{"Content-Type": {contentType}}, Body: body}
}
