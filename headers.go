package webtools

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"strconv"
	"time"
)

// MIMEType are correct identifier strings for various MIME types.
//
// Consider using one of the pre-defined types.
type MIMEType string

const (
	ContentTypeText MIMEType = "text/plain; charset=utf8"
	ContentTypeHTML MIMEType = "text/html; charset=utf-8"
	ContentTypeXML  MIMEType = "text/xml; charset=utf8"
	ContentTypeRSS  MIMEType = "application/rss+xml; charset=utf8"
	ContentTypeTOML MIMEType = "application/toml; charset=utf8"
	ContentTypeJSON MIMEType = "application/json" // implicit utf8 charset
)

// SetContentType sets the Content-Type header on w to the givien MIME
// compatible content type string.
func SetContentType(w http.ResponseWriter, filetype MIMEType) {
	w.Header().Add("Content-Type", string(filetype))
}

// SetAttachment sets the Content-Disposition header on w to the given
// filename string. Use this in conjunction with SetContentType to create
// a downloadable file in an HTTP response.
func SetAttachment(w http.ResponseWriter, filename string) {
	value := fmt.Sprintf("attachment; filename=%q", filename)
	w.Header().Set("Content-Disposition", value)
}

// RobotIndex are correct sentinel values for indicating whether a page
// should be indexed, as set in the X-Robots-Tag HTTP response header.
//
// Consider using one of the pre-defined types.
type RobotIndex string

const (
	RobotsNoIndex  RobotIndex = "noindex"
	RobotsYesIndex RobotIndex = "all"
)

// SetRobotsTag to a crawl control value (e.g. noindex)
func SetRobotsTag(w http.ResponseWriter, instruction RobotIndex) {
	w.Header().Add("X-Robots-Tag", string(instruction))
}

// SetCacheControl sets a public Cache-Control header on w with the given
// duration, rounded to seconds.
//
// A public directive marks the response as cacheable by any cache, including
// shared intermediate caches such as CDNs and reverse proxies. This is useful
// when serving static or otherwise shared content that should be cached closer
// to clients by intermediate cache layers, reducing origin traffic and
// latency. Use DisableCacheControl instead for responses that must not be
// cached.
func SetCacheControl(w http.ResponseWriter, ttl time.Duration) {
	f := ttl.Seconds()
	i := int(f)
	s := "public, max-age=" + strconv.Itoa(i)
	w.Header().Add("Cache-Control", s)
}

// DisableCacheControl sets the Cache-Control header on w to no-store,
// instructing intermediate caches to not store the response.
func DisableCacheControl(w http.ResponseWriter) {
	w.Header().Add("Cache-Control", "no-store")
}

// SetBasicAuth sets the Authorization header on r, using the given username
// and password.
//
// NOTE: if either username or password is empty, no header is set.
func SetBasicAuth(r *http.Request, username, password string) {
	// do nothing if we are missing username or password
	if username == "" || password == "" {
		return
	}

	// crazy this is not in a standard library function
	credential := fmt.Sprintf("%s:%s", username, password)
	enc := base64.StdEncoding.EncodeToString([]byte(credential))
	r.Header.Set("Authorization", "Basic "+enc)
}
