package main

import (
	"context"
	"errors"
	"strings"
	"time"

	dns "github.com/alibabacloud-go/alidns-20150109/v4/client"
)

// Never attempt to take over an existing name. Only an enabled default-line
// alias to the operator's current DDNS host can be reused. No change or
// delete API for CNAMEs exists in the service workflow.
func (h *serviceHub) dnsPlan(ctx context.Context, r forwardSpec, cfg dnsSettings) string {
	if r.ManualDNS {
		ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
		defer cancel()
		cname, err := h.lookup(ctx, r.Domain+".")
		check(err == nil && strings.EqualFold(strings.TrimSuffix(cname, "."), cfg.Domain), 409, "route_manual")
		return "manual"
	}
	check(ctx.Err() == nil, 409, "route_stale")
	cli, err := h.primary.dnsClient(cfg)
	check(err == nil, 502, "route_dns")
	label := strings.TrimSuffix(r.Domain, "."+cfg.Zone)
	records, err := cli.DescribeDomainRecords((&dns.DescribeDomainRecordsRequest{}).SetDomainName(cfg.Zone).SetSearchMode("EXACT").SetKeyWord(label).SetPageSize(100))
	checkDNSError(err)
	check(records != nil && records.Body != nil && records.Body.TotalCount != nil && records.Body.DomainRecords != nil && *records.Body.TotalCount == int64(len(records.Body.DomainRecords.Record)), 502, "route_dns")
	result := "add"
	for _, row := range records.Body.DomainRecords.Record {
		check(row != nil && row.RR != nil && row.DomainName != nil && strings.EqualFold(*row.DomainName, cfg.Zone), 502, "route_dns")
		if !strings.EqualFold(*row.RR, label) {
			continue
		} // EXACT also matches other fields.
		check(result == "add" && row.Type != nil && *row.Type == "CNAME" && row.Value != nil && strings.EqualFold(strings.TrimSuffix(*row.Value, "."), cfg.Domain) &&
			row.Line != nil && *row.Line == "default" && row.Status != nil && *row.Status == "ENABLE", 409, "route_conflict")
		result = "existing"
	}
	return result
}

func checkDNSError(err error) {
	if err == nil {
		return
	}
	var coded interface{ GetCode() *string }
	if errors.As(err, &coded) && coded.GetCode() != nil {
		switch *coded.GetCode() {
		case "Forbidden.RAM", "Forbidden", "NoPermission", "AccessDenied":
			check(false, 403, "route_permission")
		case "InvalidRR.Duplicate", "DomainRecordDuplicate", "DomainRecordConflict":
			check(false, 409, "route_conflict")
		}
	}
	check(false, 502, "route_dns")
}

func (h *serviceHub) addCNAME(r forwardSpec, cfg dnsSettings) {
	cli, err := h.primary.dnsClient(cfg)
	check(err == nil, 502, "route_dns")
	res, err := cli.AddDomainRecord((&dns.AddDomainRecordRequest{}).SetDomainName(cfg.Zone).SetRR(strings.TrimSuffix(r.Domain, "."+cfg.Zone)).SetType("CNAME").SetValue(cfg.Domain).SetTTL(600))
	checkDNSError(err)
	check(res != nil && res.Body != nil && res.Body.RecordId != nil && recordID.MatchString(*res.Body.RecordId), 502, "route_dns")
	h.primary.log.note("服务转发", r.Domain+" 的 CNAME 已添加，指向 "+cfg.Domain+"。")
}
