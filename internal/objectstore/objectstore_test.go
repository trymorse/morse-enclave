package objectstore

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"morse/backend/internal/sigv4"
)

func TestPresignMatchesTheAWSSigV4QueryExample(t *testing.T) {
	endpoint, _ := url.Parse("https://examplebucket.s3.amazonaws.com")
	b := &Bucket{Endpoint: endpoint, Region: "us-east-1", AccessKey: "AKIAIOSFODNN7EXAMPLE", SecretKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}
	got := b.Presign(http.MethodGet, "test.txt", 86400*time.Second, time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC))
	want := "https://examplebucket.s3.amazonaws.com/test.txt?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host&X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404"
	if got != want {
		t.Errorf("presigned\n%s\nwant\n%s", got, want)
	}
}

func TestPresignIsPathStyleUnderTheEndpointPathAndEscapesTheKey(t *testing.T) {
	endpoint, _ := url.Parse("https://acct.r2.cloudflarestorage.com/videos-dev/")
	b := &Bucket{Endpoint: endpoint, Region: "auto", AccessKey: "ak", SecretKey: "sk"}
	got := b.Presign(http.MethodPut, "v/a b+c", time.Minute, time.Now())
	if !strings.HasPrefix(got, "https://acct.r2.cloudflarestorage.com/videos-dev/v/a%20b%2Bc?") || !strings.Contains(got, "%2Fauto%2Fs3%2Faws4_request") || !strings.Contains(got, "X-Amz-Expires=60&") {
		t.Errorf("presigned %s", got)
	}
}

func TestDeleteSendsASignedRequestWithNoGoUserAgentAndTreatsAMissingObjectAsDeleted(t *testing.T) {
	stored := map[string]bool{"/bucket/v/1": true}
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Method+" "+r.URL.Path)
		if r.URL.Query().Get("X-Amz-Signature") == "" || r.Header.Get("Authorization") != "" || r.Header.Get("User-Agent") != "" {
			http.Error(w, "unsigned", http.StatusForbidden)
			return
		}
		if r.URL.Path == "/bucket/v/locked" {
			http.Error(w, "InternalError", http.StatusInternalServerError)
			return
		}
		if !stored[r.URL.Path] {
			http.Error(w, "NoSuchKey", http.StatusNotFound)
			return
		}
		delete(stored, r.URL.Path)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	endpoint, _ := url.Parse(srv.URL + "/bucket")
	b := &Bucket{Endpoint: endpoint, Region: "auto", AccessKey: "ak", SecretKey: "sk", Client: srv.Client()}
	if err := b.Delete(context.Background(), "v/1"); err != nil {
		t.Fatal(err)
	}
	if err := b.Delete(context.Background(), "v/1"); err != nil {
		t.Errorf("deleting a missing object: %v", err)
	}
	if len(seen) != 2 || seen[0] != "DELETE /bucket/v/1" || len(stored) != 0 {
		t.Errorf("requests %v, left %v", seen, stored)
	}
	if err := b.Delete(context.Background(), "v/locked"); err == nil {
		t.Error("a refused delete passed")
	}
	down := &Bucket{Endpoint: &url.URL{Scheme: "http", Host: "127.0.0.1:9", Path: "/secret-bucket"}, Region: "auto", AccessKey: "ak", SecretKey: "sk", Client: srv.Client()}
	if err := down.Delete(context.Background(), "v/1"); err == nil || strings.Contains(err.Error(), "secret-bucket") {
		t.Errorf("unreachable store error %v", err)
	}
}

func verifies(t *testing.T, r *http.Request, region, secret string) bool {
	t.Helper()
	q := r.URL.Query()
	signature := q.Get("X-Amz-Signature")
	q.Del("X-Amz-Signature")
	headers := map[string]string{}
	for _, name := range strings.Split(q.Get("X-Amz-SignedHeaders"), ";") {
		headers[name] = r.Header.Get(name)
		switch name {
		case "host":
			headers[name] = r.Host
		case "content-length":
			headers[name] = strconv.FormatInt(r.ContentLength, 10)
		}
	}
	at, err := time.Parse(sigv4.DateFormat, q.Get("X-Amz-Date"))
	if err != nil {
		return false
	}
	request := sigv4.Request{Method: r.Method, Path: r.URL.EscapedPath(), Query: sigv4.Query(q), Headers: headers, PayloadHash: sigv4.UnsignedPayload}
	return sigv4.Key{SecretKey: secret, Region: region, Service: "s3"}.Signature(request, at) == signature
}

func TestAPresignedUploadPassesAtTheDeclaredLengthAndFailsAtAnyOther(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !verifies(t, r, "auto", "sk") {
			http.Error(w, "SignatureDoesNotMatch", http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	endpoint, _ := url.Parse(srv.URL + "/sync")
	b := &Bucket{Endpoint: endpoint, Region: "auto", AccessKey: "ak", SecretKey: "sk"}
	location := b.PresignUpload("account/blob", 5, time.Minute, time.Now())
	if !strings.Contains(location, "X-Amz-SignedHeaders=content-length%3Bhost&") {
		t.Errorf("presigned %s, want content-length signed", location)
	}
	for body, want := range map[string]int{"12345": http.StatusOK, "123456": http.StatusForbidden, "1234": http.StatusForbidden} {
		req, _ := http.NewRequest(http.MethodPut, location, strings.NewReader(body))
		reply, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		reply.Body.Close()
		if reply.StatusCode != want {
			t.Errorf("an upload of %d bytes is %d, want %d", len(body), reply.StatusCode, want)
		}
	}
	get, err := srv.Client().Get(b.Presign(http.MethodGet, "account/blob", time.Minute, time.Now()))
	if err != nil {
		t.Fatal(err)
	}
	get.Body.Close()
	if get.StatusCode != http.StatusOK {
		t.Errorf("a presigned GET is %d, want 200", get.StatusCode)
	}
}

func TestPutSendsTheBodyItsLengthSignedAndTheHeadersTheStoreAnswersWith(t *testing.T) {
	type stored struct {
		body                []byte
		contentType, cache  string
		signedLength, token string
	}
	got := map[string]stored{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if r.Method != http.MethodPut || q.Get("X-Amz-Signature") == "" || r.Header.Get("Authorization") != "" {
			http.Error(w, "unsigned", http.StatusForbidden)
			return
		}
		body := make([]byte, r.ContentLength)
		if _, err := io.ReadFull(r.Body, body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		got[r.URL.Path] = stored{body, r.Header.Get("Content-Type"), r.Header.Get("Cache-Control"), q.Get("X-Amz-SignedHeaders"), q.Get("X-Amz-Security-Token")}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	endpoint, _ := url.Parse(srv.URL + "/bucket")
	b := &Bucket{Endpoint: endpoint, Region: "us-east-2", AccessKey: "ak", SecretKey: "sk", SessionToken: "session/token+1", Client: srv.Client()}
	if err := b.Put(context.Background(), "community/a/thumbnail.0123456789abcdef.jpg", []byte{0xFF, 0xD8, 0xFF, 1}, "image/jpeg", "public, max-age=31536000, immutable"); err != nil {
		t.Fatal(err)
	}
	s := got["/bucket/community/a/thumbnail.0123456789abcdef.jpg"]
	if !bytes.Equal(s.body, []byte{0xFF, 0xD8, 0xFF, 1}) || s.contentType != "image/jpeg" || s.cache != "public, max-age=31536000, immutable" ||
		s.signedLength != "content-length;host" || s.token != "session/token+1" {
		t.Errorf("stored %+v", s)
	}
	b.Endpoint, _ = url.Parse(srv.URL + "/refused")
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "AccessDenied", http.StatusForbidden) })
	if err := b.Put(context.Background(), "k", []byte{1}, "image/jpeg", "no-store"); err == nil {
		t.Error("a refused upload answered no error")
	}
}
