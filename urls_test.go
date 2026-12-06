package webtools

import (
	"testing"

	"github.com/shoenig/test/must"
)

func TestCreateURL(t *testing.T) {
	t.Parallel()

	orig := "http://example.org:8000"
	params := map[string]string{
		"key":    "abc123",
		"offset": "3",
	}

	u := CreateURL(orig, "/hello", params)
	must.Eq(t, "http://example.org:8000/hello?key=abc123&offset=3", u.String())
}

func TestGetDomain(t *testing.T) {
	t.Parallel()

	orig := "http://stage.example.org/foo/bar"
	result := GetDomain(orig)
	must.Eq(t, "stage.example.org", result)
}

func Test_Sanitize(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		input string
		exp   string
	}{
		{
			name:  "broken",
			input: "abc123",
			exp:   "abc123",
		},
		{
			name:  "simple",
			input: "https://example.org",
			exp:   "https://example.org",
		},
		{
			name:  "source",
			input: "https://example.org?utm_source=blah",
			exp:   "https://example.org",
		},
		{
			name:  "mix",
			input: "https://example.org?file=AA&utm_term=A",
			exp:   "https://example.org?file=AA",
		},
		{
			name:  "multiple",
			input: "https://example.org?utm_source=blah&file=AA&utm_content=none&page=2",
			exp:   "https://example.org?file=AA&page=2",
		},
		{
			name:  "social handle",
			input: "https://example.org?a=1&utm_social_handle_id=1847478489",
			exp:   "https://example.org?a=1",
		},
		{
			name:  "ad clicks",
			input: "https://example.org?gclid=abc123",
			exp:   "https://example.org",
		},
		{
			name:  "mailers",
			input: "https://example.org?mc_cid=abc234",
			exp:   "https://example.org",
		},
		{
			name:  "soc_src",
			input: "https://example.org?soc_src=123",
			exp:   "https://example.org",
		},
		{
			name:  "soc_trk",
			input: "https://example.org?soc_trk=reddit",
			exp:   "https://example.org",
		},
		{
			name:  "google ads",
			input: "https://example.org?gclsrc=aw.ds&gbraid=abc&wbraid=def&s_kwcid=xyz",
			exp:   "https://example.org",
		},
		{
			name:  "google analytics",
			input: "https://example.org?_ga=GA1.2.123&_gl=1*abc*_ga*123",
			exp:   "https://example.org",
		},
		{
			name:  "social shares",
			input: "https://example.org?igshid=abc&ref_src=twsrc%5Etfw&ref_url=https%3A%2F%2Ft.co",
			exp:   "https://example.org",
		},
		{
			name:  "linkedin",
			input: "https://example.org?li_fat_id=abc123",
			exp:   "https://example.org",
		},
		{
			name:  "pinterest",
			input: "https://example.org?epik=abc&pp=0&si=1",
			exp:   "https://example.org",
		},
		{
			name:  "mailers",
			input: "https://example.org?ml_subscriber=1&ml_subscriber_hash=abc&ck_subscriber_id=123",
			exp:   "https://example.org",
		},
		{
			name:  "mailers vero",
			input: "https://example.org?vero_id=1&vero_conv=abc",
			exp:   "https://example.org",
		},
		{
			name:  "omeda",
			input: "https://example.org?oly_anon_id=1&oly_enc_id=2",
			exp:   "https://example.org",
		},
		{
			name:  "analytics",
			input: "https://example.org?s_cid=abc&cvosrc=email&ef_id=xyz&_openstat=abc",
			exp:   "https://example.org",
		},
		{
			name:  "snapchat",
			input: "https://example.org?sc_cid=abc&sccid=def",
			exp:   "https://example.org",
		},
		{
			name:  "facebook actions",
			input: "https://example.org?fb_action_ids=1&fb_action_types=like",
			exp:   "https://example.org",
		},
		{
			name:  "email source",
			input: "https://example.org?email_source=newsletter&uclick=abc&uclick_hash=def",
			exp:   "https://example.org",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result := Sanitize(tc.input)
			must.Eq(t, tc.exp, result)
		})
	}
}
