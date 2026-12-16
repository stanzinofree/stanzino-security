package checks

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/stanzinofree/stanzino-security/internal/mail/eml"
	"github.com/stanzinofree/stanzino-security/internal/mail/report"
)

// ARC checks the structural consistency of the chain. Cryptographic
// validation is left to the receiving MTA's ARC verdict.
func ARC(ctx context.Context, msg *eml.Message) report.CheckResult {
	_ = ctx
	res := report.CheckResult{ID: "arc", Refs: []string{"RFC 8617"}, Name: "ARC", Status: report.SeverityInfo}
	if len(msg.ARCHeaders) == 0 {
		res.Summary = "no ARC chain present"
		res.Findings = append(res.Findings, report.Finding{ID: "not-used", Severity: report.SeverityInfo, Title: "ARC not used", Detail: "ARC preserves authentication results across forwarders."})
		return res
	}
	res.Status = report.SeverityPass
	res.Summary = "ARC chain structurally valid"
	res.Records = append(res.Records, msg.ARCHeaders...)

	seals := arcInstances(msg.ARCSeals, "ARC-Seal")
	ams := arcInstances(msg.ARCMessageSignatures, "ARC-Message-Signature")
	aars := arcInstances(msg.ARCAuthResults, "ARC-Authentication-Results")
	if len(seals) == 0 || len(ams) == 0 || len(aars) == 0 {
		res.Status = worse(res.Status, report.SeverityFail)
		res.Findings = append(res.Findings, report.Finding{ID: "incomplete", Severity: report.SeverityFail, Title: "ARC chain is incomplete: forwarded authentication results cannot be trusted", Detail: "Every ARC instance must contain ARC-Seal, ARC-Message-Signature and ARC-Authentication-Results."})
	}
	max := maxARCInstance(seals, ams, aars)
	for i := 1; i <= max; i++ {
		for _, set := range []struct {
			name   string
			values map[int]string
		}{{"ARC-Seal", seals}, {"ARC-Message-Signature", ams}, {"ARC-Authentication-Results", aars}} {
			if _, ok := set.values[i]; !ok {
				res.Status = worse(res.Status, report.SeverityFail)
				res.Findings = append(res.Findings, report.Finding{ID: "instance-header-missing", Severity: report.SeverityFail, Title: fmt.Sprintf("ARC i=%d has no %s: the chain is broken", i, set.name)})
			}
		}
	}
	for _, h := range msg.ARCSeals {
		fields := parseFields(h)
		if strings.EqualFold(fields["cv"], "fail") {
			res.Status = worse(res.Status, report.SeverityFail)
			res.Findings = append(res.Findings, report.Finding{ID: "chain-failed", Severity: report.SeverityFail, Title: "ARC chain validation failed (cv=fail): the message may have been altered in transit"})
		}
		if fields["a"] == "" || fields["d"] == "" || fields["s"] == "" {
			res.Status = worse(res.Status, report.SeverityWarn)
			res.Findings = append(res.Findings, report.Finding{ID: "seal-missing-tags", Severity: report.SeverityWarn, Title: "ARC-Seal lacks cryptographic fields: the seal cannot be verified", Detail: "a=, d= and s= are required to identify the ARC signature."})
		}
	}
	return res
}

func arcInstances(headers []string, kind string) map[int]string {
	out := map[int]string{}
	for _, h := range headers {
		fields := parseFields(h)
		i, err := strconv.Atoi(fields["i"])
		if err == nil && i > 0 {
			out[i] = kind
		}
	}
	return out
}

func maxARCInstance(sets ...map[int]string) int {
	max := 0
	for _, set := range sets {
		for i := range set {
			if i > max {
				max = i
			}
		}
	}
	return max
}
