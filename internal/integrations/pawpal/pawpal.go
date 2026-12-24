package pawpal

import (
	"crypto/subtle"
	"fmt"
	"math"
)

type WebhookOutcome string

const (
	WebhookUnauthorized WebhookOutcome = "unauthorized"
	WebhookMalformed    WebhookOutcome = "malformed"
	WebhookApproved     WebhookOutcome = "approved"
)

type WebhookVerification struct {
	Outcome WebhookOutcome
	OrderID int64
}

func CreateCheckoutURL(orderID int64) string {
	return fmt.Sprintf("https://pawpal.example/checkout?orderId=%d", orderID)
}

func VerifyWebhook(key, expectedKey string, payload any) WebhookVerification {
	if subtle.ConstantTimeCompare([]byte(key), []byte(expectedKey)) != 1 {
		return WebhookVerification{Outcome: WebhookUnauthorized}
	}
	payloadRecord, ok := payload.(map[string]any)
	if !ok {
		return WebhookVerification{Outcome: WebhookMalformed}
	}
	orderID, ok := payloadRecord["orderId"].(float64)
	if !ok || !safePositiveInt64(orderID) {
		return WebhookVerification{Outcome: WebhookMalformed}
	}
	if payloadRecord["status"] != "approved" {
		return WebhookVerification{Outcome: WebhookMalformed}
	}
	return WebhookVerification{Outcome: WebhookApproved, OrderID: int64(orderID)}
}

func safePositiveInt64(value float64) bool {
	return math.Trunc(value) == value &&
		value <= 9_007_199_254_740_991 &&
		value >= 0
}
