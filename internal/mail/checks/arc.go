package checks

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/stanzinofree/stanzino-security/internal/mail/eml"
	"github.com/stanzinofree/stanzino-security/internal/mail/report"
)

// ARC verifica la coerenza strutturale della catena. La validazione
// crittografica resta affidata al verdict ARC dell'MTA ricevente.
func ARC(ctx context.Context, msg *eml.Message) report.CheckResult {
	_ = ctx
	res := report.CheckResult{Name: "ARC", Status: report.SeverityInfo}
	if len(msg.ARCHeaders) == 0 {
		res.Summary = "no ARC chain present"
		res.Findings = append(res.Findings, report.Finding{Severity: report.SeverityInfo, Title: "ARC not used", Detail: "ARC preserva i risultati di autenticazione attraverso i forwarder."})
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
		res.Findings = append(res.Findings, report.Finding{Severity: report.SeverityFail, Title: "ARC chain incompleta", Detail: "Ogni istanza ARC deve contenere ARC-Seal, ARC-Message-Signature e ARC-Authentication-Results."})
	}
	max := maxARCInstance(seals, ams, aars)
	for i := 1; i <= max; i++ {
		for _, set := range []struct {
			name   string
			values map[int]string
		}{{"ARC-Seal", seals}, {"ARC-Message-Signature", ams}, {"ARC-Authentication-Results", aars}} {
			if _, ok := set.values[i]; !ok {
				res.Status = worse(res.Status, report.SeverityFail)
				res.Findings = append(res.Findings, report.Finding{Severity: report.SeverityFail, Title: fmt.Sprintf("ARC i=%d senza %s", i, set.name)})
			}
		}
	}
	for _, h := range msg.ARCSeals {
		fields := parseFields(h)
		if strings.EqualFold(fields["cv"], "fail") {
			res.Status = worse(res.Status, report.SeverityFail)
			res.Findings = append(res.Findings, report.Finding{Severity: report.SeverityFail, Title: "ARC chain validation failed (cv=fail)"})
		}
		if fields["a"] == "" || fields["d"] == "" || fields["s"] == "" {
			res.Status = worse(res.Status, report.SeverityWarn)
			res.Findings = append(res.Findings, report.Finding{Severity: report.SeverityWarn, Title: "ARC-Seal senza campi crittografici completi", Detail: "a=, d= e s= sono necessari per identificare la firma ARC."})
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
