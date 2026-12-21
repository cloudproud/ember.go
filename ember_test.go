package ember

import (
	"context"
	"crypto/ed25519"
	"net/url"
	"testing"
)

func testKey(t *testing.T) Key {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return Key{
		platformURL: &url.URL{Scheme: "https", Host: "key.example.com"},
		enrollment:  enrollment{credential: "00000000-0000-0000-0000-000000000001", key: priv},
	}
}

func TestAPIURL(t *testing.T) {
	for _, tc := range []struct {
		name, apiURL, env, want string
	}{
		{name: "unset", want: "https://key.example.com/v1/capture"},
		{name: "empty", apiURL: "  ", want: "https://key.example.com/v1/capture"},
		{name: "override", apiURL: " https://api.example.com/base ", want: "https://api.example.com/base/v1/capture"},
		{name: "env", env: "https://env.example.com", want: "https://env.example.com/v1/capture"},
		{name: "config beats env", apiURL: "https://api.example.com", env: "https://env.example.com",
			want: "https://api.example.com/v1/capture"},
		{name: "not http", apiURL: "ftp://api.example.com"},
		{name: "query", apiURL: "https://api.example.com/?a=b"},
		{name: "user", apiURL: "https://u:p@api.example.com"},
		{name: "plain http outside loopback", apiURL: "http://api.example.com"},
		{name: "invalid env", env: "api.example.com"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("EMBER_API_URL", tc.env)
			t.Setenv("EMBER_ALLOW_INSECURE_HTTP", "")
			c, err := New(context.Background(), Config{Service: "shop", Key: testKey(t), APIURL: tc.apiURL})
			if tc.want == "" {
				if err == nil {
					c.Close(context.Background())
					t.Fatal("New accepted an invalid API URL")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close(context.Background())
			if got := c.platform.captureURL; got != tc.want {
				t.Fatalf("capture URL %s, want %s", got, tc.want)
			}
		})
	}
}
