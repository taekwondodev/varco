package awssts

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/taekwondodev/varco/internal/keychain"
	"github.com/taekwondodev/varco/internal/policy"
	"github.com/taekwondodev/varco/internal/vault"
)

func TestSTSAssumeRoleSigV4AndCaching(t *testing.T) {
	var calls atomic.Int32
	mockSTS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/") ||
			!strings.Contains(auth, "/eu-south-1/sts/aws4_request, SignedHeaders=") ||
			!strings.Contains(auth, ", Signature=") {
			http.Error(w, "invalid sigv4 header: "+auth, http.StatusForbidden)
			return
		}
		if r.Header.Get("X-Amz-Date") == "" || r.Header.Get("X-Amz-Content-Sha256") == "" {
			http.Error(w, "missing amz headers", http.StatusBadRequest)
			return
		}
		if err := r.ParseForm(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if r.Form.Get("Action") != "AssumeRole" ||
			r.Form.Get("RoleArn") != "arn:aws:iam::123456789012:role/readonly" ||
			r.Form.Get("SourceIdentity") != "varco-s1" ||
			!strings.Contains(r.Form.Get("Policy"), "s3:GetObject") {
			http.Error(w, "unexpected form: "+r.Form.Encode(), http.StatusBadRequest)
			return
		}

		exp := time.Now().UTC().Add(15 * time.Minute).Format(time.RFC3339)
		w.Header().Set("Content-Type", "text/xml")
		_, _ = w.Write([]byte(`<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <AssumeRoleResult>
    <Credentials>
      <AccessKeyId>ASIA_TEMP_KEY</AccessKeyId>
      <SecretAccessKey>TEMP_SECRET_KEY</SecretAccessKey>
      <SessionToken>TEMP_SESSION_TOKEN</SessionToken>
      <Expiration>` + exp + `</Expiration>
    </Credentials>
  </AssumeRoleResult>
</AssumeRoleResponse>`))
	}))
	defer mockSTS.Close()

	dir := t.TempDir()
	store, err := vault.Open(filepath.Join(dir, "vault.enc"), keychain.NewMemoryProvider(nil))
	if err != nil {
		t.Fatalf("open vault: %v", err)
	}
	defer store.Close()

	if err := store.SetAWSRole("aws-ro", vault.AWSRoleCredential{
		AccessKeyID:     vault.NewSecret("AKIAIOSFODNN7EXAMPLE"),
		SecretAccessKey: vault.NewSecret("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"),
		RoleARN:         "arn:aws:iam::123456789012:role/readonly",
		Region:          "eu-south-1",
		Endpoint:        mockSTS.URL,
	}); err != nil {
		t.Fatalf("SetAWSRole: %v", err)
	}

	broker := NewBroker(store, mockSTS.Client())
	grant := &policy.AWSGrant{
		Secret:          "aws-ro",
		SessionPolicy:   json.RawMessage(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject"],"Resource":"*"}]}`),
		DurationSeconds: 900,
	}

	creds1, roleARN, err := broker.AssumeRole(context.Background(), "s1", grant)
	if err != nil {
		t.Fatalf("AssumeRole 1 failed: %v", err)
	}
	if roleARN != "arn:aws:iam::123456789012:role/readonly" || creds1.AccessKeyID != "ASIA_TEMP_KEY" || creds1.Token != "TEMP_SESSION_TOKEN" {
		t.Fatalf("unexpected creds: %+v", creds1)
	}

	creds2, _, err := broker.AssumeRole(context.Background(), "s1", grant)
	if err != nil || creds2.AccessKeyID != creds1.AccessKeyID {
		t.Fatalf("AssumeRole 2 (cached) failed: %v", err)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("expected 1 STS call (cached), got %d", got)
	}
}
