package webtools

import "strings"

// CSPOption customizes a Content-Security-Policy built from DefaultCSP.
//
// Construct options using the With* functions in this package. The zero
// options (a nil slice) reproduce DefaultCSP exactly.
type CSPOption func(*csp)

// csp is the internal representation of a Content-Security-Policy, holding
// each directive in declaration order.
type csp struct {
	directives []directive
}

// directive is a single Content-Security-Policy directive: a name and its
// whitespace separated value.
type directive struct {
	name  string
	value string
}

// BuildCSP returns a Content-Security-Policy string built from DefaultCSP,
// applying each option in order. Passing no options returns DefaultCSP
// verbatim.
func BuildCSP(opts ...CSPOption) string {
	c := parseCSP(DefaultCSP)
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	return c.String()
}

// WithScriptSrc appends the given origins to the script-src directive,
// retaining the default 'self' source.
func WithScriptSrc(origins ...string) CSPOption {
	return func(c *csp) { c.append("script-src", origins...) }
}

// WithStyleSrc appends the given origins to the style-src directive,
// retaining the default 'self' source.
func WithStyleSrc(origins ...string) CSPOption {
	return func(c *csp) { c.append("style-src", origins...) }
}

// WithImgSrc appends the given origins to the img-src directive, retaining
// the default 'self' source.
func WithImgSrc(origins ...string) CSPOption {
	return func(c *csp) { c.append("img-src", origins...) }
}

// WithFontSrc appends the given origins to the font-src directive, retaining
// the default 'self' source.
func WithFontSrc(origins ...string) CSPOption {
	return func(c *csp) { c.append("font-src", origins...) }
}

// WithConnectSrc appends the given origins to the connect-src directive,
// retaining the default 'self' source.
func WithConnectSrc(origins ...string) CSPOption {
	return func(c *csp) { c.append("connect-src", origins...) }
}

// WithFrameSrc appends the given origins to the frame-src directive. Note that
// DefaultCSP does not declare frame-src; this option adds the directive with
// the given origins.
func WithFrameSrc(origins ...string) CSPOption {
	return func(c *csp) { c.append("frame-src", origins...) }
}

// WithCSP replaces the entire policy with the given string. Use it when a
// fully custom Content-Security-Policy is required instead of DefaultCSP with
// overrides.
func WithCSP(s string) CSPOption {
	return func(c *csp) {
		c.directives = parseCSP(s).directives
	}
}

// parseCSP splits a serialized Content-Security-Policy into its directives.
func parseCSP(s string) *csp {
	c := &csp{}
	for _, part := range strings.Split(s, "; ") {
		name, value, _ := strings.Cut(part, " ")
		c.directives = append(c.directives, directive{name: name, value: value})
	}
	return c
}

// String serializes the policy back into a single header value.
func (c *csp) String() string {
	parts := make([]string, 0, len(c.directives))
	for _, d := range c.directives {
		parts = append(parts, d.name+" "+d.value)
	}
	return strings.Join(parts, "; ")
}

// append adds origins to the named directive, retaining any existing value.
func (c *csp) append(name string, origins ...string) {
	for i := range c.directives {
		if c.directives[i].name == name {
			c.directives[i].value += " " + strings.Join(origins, " ")
			return
		}
	}

	// directive not present; add a new one
	c.directives = append(c.directives, directive{name: name, value: strings.Join(origins, " ")})
}
