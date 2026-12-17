package uploads

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"
)

const signedDownloadTTL = 5 * time.Minute

func CreateSignedDownloadPath(signingKey [32]byte, fileID int64, now time.Time) string {
	expires := now.Unix() + int64(signedDownloadTTL.Seconds())
	signature := signDownload(signingKey, fileID, expires)
	return fmt.Sprintf("/files/%d/signed-download?expires=%d&signature=%s", fileID, expires, signature)
}

func VerifySignedDownload(signingKey [32]byte, fileID int64, expiresValue, signature string, now time.Time) bool {
	if expiresValue == "" || strings.Trim(expiresValue, "0123456789") != "" || len(signature) != sha256.Size*2 {
		return false
	}
	expires, err := strconv.ParseInt(expiresValue, 10, 64)
	if err != nil {
		log.Printf("verifySignDownload parseint: %v\n", err)
		return false
	}
	providedSignature, err := hex.DecodeString(signature)
	if err != nil {
		log.Printf("VerifySignedDownload provided decodestring: %v\n", err)
		return false
	}
	expectedSignature, err := hex.DecodeString(signDownload(signingKey, fileID, expires))
	if err != nil {
		log.Printf("VerifySignedDownload expected decodestring: %v\n", err)
		return false
	}
	return expires >= now.Unix() && subtle.ConstantTimeCompare(expectedSignature, providedSignature) == 1
}

func signDownload(signingKey [32]byte, fileID, expires int64) string {
	mac := hmac.New(sha256.New, signingKey[:])
	_, err := fmt.Fprintf(mac, "GET\n/files/%d/signed-download\n%d", fileID, expires)
	if err != nil {
		log.Printf("signDownload Fprintf: %v\n", err)
		return ""
	}
	signature := hex.EncodeToString(mac.Sum(nil))
	return signature
}
