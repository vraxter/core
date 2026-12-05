// Package license implements 100% offline, Ed25519-signed commercial licensing
// with strict separation between commercial licensing and operational authority
// (never destructive, zero phone-home, honest 3-level offline clock handling).
package license

import (
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/vraxter/core/internal/crypto"
	"github.com/vraxter/core/pkg/kernel"
)

const (
	// MinorClockDriftAllowance is the plausible manual/NTP backward adjustment
	// threshold (15 minutes) that is audited and allowed without entering grace.
	MinorClockDriftAllowance = 15 * time.Minute

	nonDestructivePolicyDesc = "non_destructive: commercial licensing is strictly separated from operational authority; authorized operations, stored data, and forensic audit logging are NEVER destroyed or killed remotely"
	temporalHonestyDesc      = "temporal_high_water_mark detects offline clock anomalies but is NOT a trusted offline clock; replay and rollback security relies on monotonic node_generation/seq independent of wall-clock time"
)

// SignLicense signs a commercial LicensePayload with Vraxter LLC's Ed25519 key.
func SignLicense(payload kernel.LicensePayload, priv ed25519.PrivateKey) (kernel.LicenseFile, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return kernel.LicenseFile{}, kernel.WrapError(kernel.ErrCryptoFailure, "license.SignLicense", "valid Ed25519 private key required")
	}
	if payload.FormatVersion == 0 {
		payload.FormatVersion = 1
	}
	if strings.TrimSpace(payload.LicenseID) == "" || strings.TrimSpace(payload.Licensee) == "" {
		return kernel.LicenseFile{}, kernel.WrapError(kernel.ErrLicenseInvalid, "license.SignLicense", "license_id and licensee are required")
	}
	canon, err := crypto.CanonicalMarshal(payload)
	if err != nil {
		return kernel.LicenseFile{}, err
	}
	sigHex, err := crypto.SignEd25519Hex(priv, canon)
	if err != nil {
		return kernel.LicenseFile{}, err
	}
	pub := priv.Public().(ed25519.PublicKey)
	return kernel.LicenseFile{
		Payload:      payload,
		SignerPubKey: hex.EncodeToString(pub),
		Signature:    sigHex,
	}, nil
}

// VerifyOffline verifies lf against trustedPubKeys (zero network calls) and
// applies the 3-level honest offline clock & non-destructive grace evaluation.
// Returns (status, newHighWaterMark, error). Only signature/format corruption
// returns a hard error; expiration or clock anomalies return a structured
// non-destructive LicenseStatus.
func VerifyOffline(
	lf kernel.LicenseFile,
	trustedPubKeys []ed25519.PublicKey,
	observedNow time.Time,
	highWaterMark time.Time,
) (kernel.LicenseStatus, time.Time, error) {
	if observedNow.IsZero() {
		observedNow = time.Now().UTC()
	} else {
		observedNow = observedNow.UTC()
	}
	if len(trustedPubKeys) == 0 {
		return kernel.LicenseStatus{}, highWaterMark, kernel.WrapError(kernel.ErrLicenseInvalid, "license.VerifyOffline", "at least one trusted Vraxter LLC license public key is required")
	}
	if lf.Payload.FormatVersion != 1 || strings.TrimSpace(lf.Payload.LicenseID) == "" {
		return kernel.LicenseStatus{}, highWaterMark, kernel.WrapError(kernel.ErrLicenseInvalid, "license.VerifyOffline", "invalid license format_version or empty license_id")
	}
	sigBytes, err := hex.DecodeString(strings.TrimSpace(lf.Signature))
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return kernel.LicenseStatus{}, highWaterMark, kernel.WrapError(kernel.ErrLicenseInvalid, "license.VerifyOffline", "malformed Ed25519 license signature")
	}
	canon, err := crypto.CanonicalMarshal(lf.Payload)
	if err != nil {
		return kernel.LicenseStatus{}, highWaterMark, kernel.WrapError(kernel.ErrLicenseInvalid, "license.VerifyOffline", err.Error())
	}
	if !crypto.VerifyWithTrustedKeys(trustedPubKeys, canon, sigBytes) {
		return kernel.LicenseStatus{}, highWaterMark, kernel.WrapError(kernel.ErrLicenseInvalid, "license.VerifyOffline", "Ed25519 license signature invalid")
	}

	// Evaluate 3-level offline clock posture without trusting backward jumps.
	nextHWM := highWaterMark.UTC()
	clockLevel := kernel.ClockNormal
	var deltaSec int64
	if !highWaterMark.IsZero() && observedNow.Before(highWaterMark.UTC()) {
		backward := highWaterMark.UTC().Sub(observedNow)
		deltaSec = -int64(backward.Seconds())
		if backward <= MinorClockDriftAllowance {
			clockLevel = kernel.ClockMinorAdjustment
		} else {
			clockLevel = kernel.ClockAnomalyGrace
		}
	} else {
		nextHWM = observedNow
	}

	effectiveNow := observedNow
	if !nextHWM.IsZero() && nextHWM.After(effectiveNow) {
		effectiveNow = nextHWM
	}

	graceDays := lf.Payload.GraceDays
	if graceDays < 0 {
		graceDays = 0
	}
	exp := lf.Payload.ExpiresAt.UTC()
	graceEnd := exp.Add(time.Duration(graceDays) * 24 * time.Hour)

	st := kernel.LicenseStatus{
		NonDestructivePolicy: nonDestructivePolicyDesc,
		TemporalHonestyNote:  temporalHonestyDesc,
		LicenseID:            lf.Payload.LicenseID,
		Licensee:             lf.Payload.Licensee,
		Edition:              lf.Payload.Edition,
		ClockLevel:           clockLevel,
		HighWaterMarkUTC:     nextHWM.Format(time.RFC3339),
		ObservedClockUTC:     observedNow.Format(time.RFC3339),
		ClockDeltaSeconds:    deltaSec,
	}

	switch {
	case !exp.IsZero() && effectiveNow.After(graceEnd):
		st.Valid = false
		st.Expired = true
		st.ClockLevel = kernel.ClockUntrustedExpired
		st.Summary = fmt.Sprintf("license %s expired on %s (past %d-day grace); non-destructive commercial policy active", lf.Payload.LicenseID, exp.Format(time.RFC3339), graceDays)
	case !exp.IsZero() && effectiveNow.After(exp):
		st.Valid = true
		st.Expired = true
		st.InGracePeriod = true
		st.ClockLevel = kernel.ClockAnomalyGrace
		st.Summary = fmt.Sprintf("license %s in non-destructive grace period until %s", lf.Payload.LicenseID, graceEnd.Format(time.RFC3339))
	case clockLevel == kernel.ClockAnomalyGrace:
		st.Valid = true
		st.InGracePeriod = true
		st.Summary = fmt.Sprintf("significant backward clock anomaly (%ds) detected against high-water mark; audited and running in grace period", deltaSec)
	case clockLevel == kernel.ClockMinorAdjustment:
		st.Valid = true
		st.Summary = fmt.Sprintf("minor backward clock adjustment (%ds) audited; license %s active", deltaSec, lf.Payload.LicenseID)
	default:
		st.Valid = true
		st.Summary = fmt.Sprintf("license %s (%s) verified offline", lf.Payload.LicenseID, lf.Payload.Edition)
	}
	return st, nextHWM, nil
}
