package awssts

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/taekwondodev/varco/internal/policy"
	"github.com/taekwondodev/varco/internal/vault"
)

const (
	defaultDurationSeconds = 900
	cacheMargin            = 2 * time.Minute
)

// ContainerCredentials matches the native AWS_CONTAINER_CREDENTIALS_FULL_URI JSON contract
// consumed by AWS CLI, AWS SDKs, and Terraform.
type ContainerCredentials struct {
	AccessKeyID     string `json:"AccessKeyId"`
	SecretAccessKey string `json:"SecretAccessKey"`
	Token           string `json:"Token"`
	Expiration      string `json:"Expiration"`
}

type cachedCreds struct {
	creds     ContainerCredentials
	expiresAt time.Time
}

type Broker struct {
	vault      *vault.Store
	httpClient *http.Client
	now        func() time.Time

	mu    sync.Mutex
	cache map[string]cachedCreds
}

func NewBroker(store *vault.Store, httpClient *http.Client) *Broker {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 20 * time.Second}
	}
	return &Broker{
		vault:      store,
		httpClient: httpClient,
		now:        func() time.Time { return time.Now().UTC() },
		cache:      make(map[string]cachedCreds),
	}
}

func (b *Broker) SetClock(fn func() time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.now = fn
}

func (b *Broker) DropSession(sessionID string) {
	b.mu.Lock()
	delete(b.cache, sessionID)
	b.mu.Unlock()
}

func (b *Broker) AssumeRole(ctx context.Context, sessionID string, grant *policy.AWSGrant) (ContainerCredentials, string, error) {
	if grant == nil {
		return ContainerCredentials{}, "", errors.New("aws grant is required")
	}

	cred, err := b.vault.GetAWSRole(grant.Secret)
	if err != nil {
		return ContainerCredentials{}, "", err
	}

	b.mu.Lock()
	now := b.now()
	if cached, ok := b.cache[sessionID]; ok && now.Add(cacheMargin).Before(cached.expiresAt) {
		b.mu.Unlock()
		return cached.creds, cred.RoleARN, nil
	}
	b.mu.Unlock()

	duration := grant.DurationSeconds
	if duration <= 0 {
		duration = defaultDurationSeconds
	}

	form := url.Values{}
	form.Set("Action", "AssumeRole")
	form.Set("Version", "2011-06-15")
	form.Set("RoleArn", cred.RoleARN)
	form.Set("RoleSessionName", "varco-"+sessionID)
	form.Set("SourceIdentity", "varco-"+sessionID)
	form.Set("DurationSeconds", strconv.Itoa(duration))
	if len(grant.SessionPolicy) > 0 {
		form.Set("Policy", string(grant.SessionPolicy))
	}

	endpoint := cred.Endpoint
	if endpoint == "" {
		endpoint = fmt.Sprintf("https://sts.%s.amazonaws.com/", cred.Region)
	}
	bodyStr := form.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(bodyStr))
	if err != nil {
		return ContainerCredentials{}, cred.RoleARN, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	if !cred.SessionToken.Empty() {
		req.Header.Set("X-Amz-Security-Token", cred.SessionToken.Expose())
	}

	if err := SignV4(req, []byte(bodyStr), cred.AccessKeyID.Expose(), cred.SecretAccessKey.Expose(), cred.Region, "sts", now); err != nil {
		return ContainerCredentials{}, cred.RoleARN, err
	}

	resp, err := b.httpClient.Do(req)
	if err != nil {
		return ContainerCredentials{}, cred.RoleARN, fmt.Errorf("sts AssumeRole request failed: %w", err)
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return ContainerCredentials{}, cred.RoleARN, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return ContainerCredentials{}, cred.RoleARN, fmt.Errorf("sts returned %d: %s", resp.StatusCode, strings.TrimSpace(string(respBytes)))
	}

	var parsed struct {
		Result struct {
			Credentials struct {
				AccessKeyId     string `xml:"AccessKeyId"`
				SecretAccessKey string `xml:"SecretAccessKey"`
				SessionToken    string `xml:"SessionToken"`
				Expiration      string `xml:"Expiration"`
			} `xml:"Credentials"`
		} `xml:"AssumeRoleResult"`
	}
	if err := xml.Unmarshal(respBytes, &parsed); err != nil {
		return ContainerCredentials{}, cred.RoleARN, fmt.Errorf("decode sts response: %w", err)
	}
	c := parsed.Result.Credentials
	if c.AccessKeyId == "" || c.SecretAccessKey == "" || c.SessionToken == "" || c.Expiration == "" {
		return ContainerCredentials{}, cred.RoleARN, errors.New("sts response missing credentials")
	}
	expTime, err := time.Parse(time.RFC3339, c.Expiration)
	if err != nil {
		return ContainerCredentials{}, cred.RoleARN, fmt.Errorf("parse sts expiration %q: %w", c.Expiration, err)
	}

	out := ContainerCredentials{
		AccessKeyID:     c.AccessKeyId,
		SecretAccessKey: c.SecretAccessKey,
		Token:           c.SessionToken,
		Expiration:      expTime.UTC().Format(time.RFC3339),
	}

	b.mu.Lock()
	b.cache[sessionID] = cachedCreds{creds: out, expiresAt: expTime.UTC()}
	b.mu.Unlock()

	return out, cred.RoleARN, nil
}

// SignV4 signs an HTTP request using AWS Signature Version 4 (AWS4-HMAC-SHA256).
func SignV4(req *http.Request, payload []byte, accessKey, secretKey, region, service string, now time.Time) error {
	now = now.UTC()
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")

	payloadSum := sha256.Sum256(payload)
	payloadHash := hex.EncodeToString(payloadSum[:])

	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	req.Header.Set("Host", host)
	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)

	canonicalURI := req.URL.EscapedPath()
	if canonicalURI == "" {
		canonicalURI = "/"
	}
	canonicalQuery := canonicalizeQuery(req.URL.Query())

	headerNames := make([]string, 0, len(req.Header))
	canonHeadersMap := make(map[string]string, len(req.Header))
	for k, vals := range req.Header {
		lk := strings.ToLower(k)
		if lk != "host" && lk != "content-type" && !strings.HasPrefix(lk, "x-amz-") {
			continue
		}
		cleaned := make([]string, len(vals))
		for i, v := range vals {
			cleaned[i] = strings.Join(strings.Fields(strings.TrimSpace(v)), " ")
		}
		canonHeadersMap[lk] = strings.Join(cleaned, ",")
		headerNames = append(headerNames, lk)
	}
	sort.Strings(headerNames)

	var canonHeaders strings.Builder
	for _, k := range headerNames {
		canonHeaders.WriteString(k)
		canonHeaders.WriteByte(':')
		canonHeaders.WriteString(canonHeadersMap[k])
		canonHeaders.WriteByte('\n')
	}
	signedHeaders := strings.Join(headerNames, ";")

	canonicalReq := strings.Join([]string{
		req.Method,
		canonicalURI,
		canonicalQuery,
		canonHeaders.String(),
		signedHeaders,
		payloadHash,
	}, "\n")

	reqSum := sha256.Sum256([]byte(canonicalReq))
	credentialScope := fmt.Sprintf("%s/%s/%s/aws4_request", dateStamp, region, service)
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		credentialScope,
		hex.EncodeToString(reqSum[:]),
	}, "\n")

	signingKey := deriveSigningKey(secretKey, dateStamp, region, service)
	sig := hex.EncodeToString(hmacSHA256(signingKey, []byte(stringToSign)))

	authHeader := fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		accessKey, credentialScope, signedHeaders, sig)
	req.Header.Set("Authorization", authHeader)
	return nil
}

func canonicalizeQuery(q url.Values) string {
	if len(q) == 0 {
		return ""
	}
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		vals := append([]string(nil), q[k]...)
		sort.Strings(vals)
		for _, v := range vals {
			parts = append(parts, awsURIEncode(k)+"="+awsURIEncode(v))
		}
	}
	return strings.Join(parts, "&")
}

func awsURIEncode(s string) string {
	escaped := url.QueryEscape(s)
	escaped = strings.ReplaceAll(escaped, "+", "%20")
	escaped = strings.ReplaceAll(escaped, "*", "%2A")
	escaped = strings.ReplaceAll(escaped, "%7E", "~")
	return escaped
}

func deriveSigningKey(secretKey, dateStamp, region, service string) []byte {
	kDate := hmacSHA256([]byte("AWS4"+secretKey), []byte(dateStamp))
	kRegion := hmacSHA256(kDate, []byte(region))
	kService := hmacSHA256(kRegion, []byte(service))
	return hmacSHA256(kService, []byte("aws4_request"))
}

func hmacSHA256(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(data)
	return mac.Sum(nil)
}
