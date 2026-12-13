package com.prototype.vulnwatch.service.vulningestion;

import com.prototype.vulnwatch.client.http.OsvApiClient.OsvSeverity;
import java.util.List;
import java.util.Map;

/** CVSS v3 base scores; an absent or unsupported vector remains unknown. */
final class OsvCvss {
    record Score(double value, String vector) {}
    static Score score(List<OsvSeverity> severities) {
        if (severities == null) return null;
        for (var severity : severities) {
            if (!"CVSS_V3".equals(severity.getType())) continue;
            var metrics = com.prototype.vulnwatch.util.CvssUtil.parse(severity.getScore());
            if (metrics == null || !List.of("3.0", "3.1").contains(metrics.version())) continue;
            Map<String,String> m = metrics.allMetrics();
            if (!List.of("U","C").contains(m.getOrDefault("S",""))) continue;
            boolean changed = "C".equals(m.get("S"));
            try {
                double av = weight(m,"AV",Map.of("N",.85,"A",.62,"L",.55,"P",.20));
                double ac = weight(m,"AC",Map.of("L",.77,"H",.44));
                double pr = weight(m,"PR",Map.of("N",.85,"L",changed?.68:.62,"H",changed?.50:.27));
                double ui = weight(m,"UI",Map.of("N",.85,"R",.62));
                var impactWeights = Map.of("N",0.0,"L",.22,"H",.56);
                double isc = 1-(1-weight(m,"C",impactWeights))*(1-weight(m,"I",impactWeights))*(1-weight(m,"A",impactWeights));
                double impact = changed ? 7.52*(isc-.029)-3.25*Math.pow(isc-.02,15) : 6.42*isc;
                double base = impact<=0 ? 0 : Math.min(10,(impact+8.22*av*ac*pr*ui)*(changed?1.08:1));
                return new Score(base == 0 ? 0.0 : Math.ceil(base*10-1e-9)/10, severity.getScore());
            } catch (IllegalArgumentException invalid) { /* Try the next complete supported vector. */ }
        }
        return null;
    }
    private static double weight(Map<String,String> metrics,String name,Map<String,Double> weights) {
        Double value=weights.get(metrics.getOrDefault(name,""));
        if(value==null)throw new IllegalArgumentException("Incomplete CVSS vector");
        return value;
    }
}
