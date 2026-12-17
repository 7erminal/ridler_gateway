package observability

import "testing"

func TestSafePath(t *testing.T) {
	cases := map[string]string{
		"/v1/customers/phone-number/0244123456":                    "/v1/customers/phone-number/:id",
		"/v1/customers/7342911":                                    "/v1/customers/:id",
		"/v1/wallets/6f1c2b5a-9d3e-4c1a-8b7f-0a1b2c3d4e5f/pockets": "/v1/wallets/:id/pockets",
		"/v1/auth/login":                                           "/v1/auth/login",
		"/":                                                        "/",
	}
	for in, want := range cases {
		if got := SafePath(in); got != want {
			t.Errorf("%s -> %s, want %s", in, got, want)
		}
	}
}
