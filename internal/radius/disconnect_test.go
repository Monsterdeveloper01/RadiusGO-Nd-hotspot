package radius_test

import (
	"context"
	"testing"

	"radius-core/internal/radius"
)

func TestSendDisconnectRequest_Validation(t *testing.T) {
	ctx := context.Background()

	// Missing NAS IP
	err := radius.SendDisconnectRequest(ctx, radius.DisconnectOptions{})
	if err == nil {
		t.Fatal("expected error on missing NAS IP, got nil")
	}

	// Missing Secret
	err = radius.SendDisconnectRequest(ctx, radius.DisconnectOptions{
		NASIP: "10.80.80.1",
	})
	if err == nil {
		t.Fatal("expected error on missing Secret, got nil")
	}
}
