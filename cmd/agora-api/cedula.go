package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/felicabrera/agora/internal/cedula"
	"github.com/felicabrera/agora/internal/config"
)

// startCedula sets up authentication with the identity card and keeps its
// revocation list fresh until ctx ends. It returns nil while the feature is not
// configured.
func startCedula(ctx context.Context, cfg config.Cedula, logger *slog.Logger) (*cedula.Service, error) {
	if !cfg.Enabled() {
		return nil, nil
	}
	anchors, err := cedula.LoadAnchors(
		cedula.AnchorFile{Path: cfg.RootFile, Fingerprint: cfg.RootFingerprint},
		cedula.AnchorFile{Path: cfg.IssuerFile, Fingerprint: cfg.IssuerFingerprint},
	)
	if err != nil {
		return nil, err
	}
	crl := cedula.NewCRLCache(cfg.CRLURL, anchors.Issuer, logger)
	service, err := cedula.NewService(anchors, crl)
	if err != nil {
		return nil, err
	}
	// The first download does not hold up the start: until it arrives the
	// challenge endpoint answers 503.
	go crl.Run(ctx)
	return service, nil
}

// challengeResponse is what the app signs (challenge) and returns as received
// with the signature (challenge and seal). Seal is base64.
type challengeResponse struct {
	Challenge string `json:"challenge"`
	Seal      []byte `json:"seal"`
	ExpiresAt string `json:"expires_at"`
}

func challengeHandler(logger *slog.Logger, card *cedula.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := card.Challenge(r.PathValue("election"))
		switch {
		case errors.Is(err, cedula.ErrElection):
			writeJSON(w, logger, http.StatusBadRequest, map[string]string{"error": "invalid_election"})
		case errors.Is(err, cedula.ErrUnavailable):
			writeJSON(w, logger, http.StatusServiceUnavailable, map[string]string{"error": "unavailable"})
		case err != nil:
			logger.Error("issuing a card challenge", "error", err)
			writeJSON(w, logger, http.StatusInternalServerError, map[string]string{"error": "internal"})
		default:
			writeJSON(w, logger, http.StatusOK, challengeResponse{
				Challenge: string(c.Message),
				Seal:      c.Seal,
				ExpiresAt: c.Expires.Format(time.RFC3339),
			})
		}
	}
}
