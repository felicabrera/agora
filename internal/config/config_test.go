package config

import "testing"

func TestCedulaConfig(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.Cedula.Enabled() || c.Cedula.CRLURL != "http://ca.minterior.gub.uy/crls/ca.crl" {
		t.Fatalf("defaults: %+v", c.Cedula)
	}

	vars := []string{"AGORA_CEDULA_ROOT", "AGORA_CEDULA_ROOT_SHA256", "AGORA_CEDULA_ISSUER", "AGORA_CEDULA_ISSUER_SHA256"}
	for i, v := range vars {
		t.Setenv(v, "x")
		c, err := Load()
		if i < len(vars)-1 {
			if err == nil {
				t.Errorf("accepted %d of the %d values", i+1, len(vars))
			}
			continue
		}
		if err != nil || !c.Cedula.Enabled() {
			t.Fatalf("all four: %v", err)
		}
	}
	for _, u := range []string{"ca.crl", "file:///etc/ca.crl", "ftp://host/ca.crl", "http://"} {
		t.Setenv("AGORA_CEDULA_CRL_URL", u)
		if _, err := Load(); err == nil {
			t.Errorf("accepted the list URL %q", u)
		}
	}
}
