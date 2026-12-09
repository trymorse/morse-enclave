package sigv4

import (
	"net/url"
	"testing"
	"time"
)

func TestTheSignerMatchesAWSsPublishedSigV4Examples(t *testing.T) {
	suite := time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC)
	example := Key{AccessKey: "AKIDEXAMPLE", SecretKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", Region: "us-east-1"}
	vanilla, iam := example, example
	vanilla.Service, iam.Service = "service", "iam"
	s3 := Key{AccessKey: "AKIAIOSFODNN7EXAMPLE", SecretKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", Region: "us-east-1", Service: "s3"}
	s3At := time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC)
	presigned := url.Values{
		"X-Amz-Algorithm": {Algorithm}, "X-Amz-Credential": {s3.Credential(s3At)}, "X-Amz-Date": {"20130524T000000Z"},
		"X-Amz-Expires": {"86400"}, "X-Amz-SignedHeaders": {"host"},
	}
	for _, tc := range []struct {
		name string
		key  Key
		at   time.Time
		req  Request
		want string
	}{
		{
			name: "get-vanilla from the SigV4 test suite", key: vanilla, at: suite,
			req:  Request{Method: "GET", Path: "/", Headers: map[string]string{"host": "example.amazonaws.com", "x-amz-date": "20150830T123600Z"}, PayloadHash: PayloadHash(nil)},
			want: "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31",
		},
		{
			name: "the IAM ListUsers example from the SigV4 guide", key: iam, at: suite,
			req: Request{Method: "GET", Path: "/", Query: Query(url.Values{"Version": {"2010-05-08"}, "Action": {"ListUsers"}}), PayloadHash: PayloadHash(nil),
				Headers: map[string]string{"content-type": "application/x-www-form-urlencoded; charset=utf-8", "host": "iam.amazonaws.com", "x-amz-date": "20150830T123600Z"}},
			want: "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7",
		},
		{
			name: "the S3 presigned GET example", key: s3, at: s3At,
			req:  Request{Method: "GET", Path: "/test.txt", Query: Query(presigned), Headers: map[string]string{"host": "examplebucket.s3.amazonaws.com"}, PayloadHash: UnsignedPayload},
			want: "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404",
		},
	} {
		if got := tc.key.Authorization(tc.req, tc.at); got != tc.want {
			t.Errorf("%s signs as\n%s\nwant\n%s", tc.name, got, tc.want)
		}
	}
}
