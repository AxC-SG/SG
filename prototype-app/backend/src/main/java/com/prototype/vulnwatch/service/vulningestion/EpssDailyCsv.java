package com.prototype.vulnwatch.service.vulningestion;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.zip.GZIPInputStream;

/** FIRST's full daily snapshot. Missing scores remain missing, never numeric zero. */
final class EpssDailyCsv {
    record Score(double probability, double percentile) {}
    record Snapshot(String model, Instant published, Map<String,Score> scores) {}
    static Snapshot read(InputStream input) throws IOException {
        byte[] expanded;
        try(var gzip=new GZIPInputStream(input)) { expanded=gzip.readNBytes(64*1024*1024+1); }
        if(expanded.length>64*1024*1024)throw new IOException("EPSS expanded data exceeds 64 MiB");
        String[] lines=new String(expanded,StandardCharsets.UTF_8).split("\\R");
        if(lines.length<3 || !lines[0].startsWith("#") || !"cve,epss,percentile".equals(lines[1]))
            throw new IOException("EPSS daily snapshot header is missing");
        String model=null;Instant published=null;
        try {
            for(String field:lines[0].substring(1).split(",")) {
                String[] value=field.trim().split(":",2);
                if(value.length!=2)continue;
                if(value[0].equals("model_version"))model=value[1];
                if(value[0].equals("score_date"))published=Instant.parse(value[1]);
            }
            if(model==null || model.length()>100 || published==null)throw new IllegalArgumentException("Snapshot identity missing");
            Map<String,Score> scores=new HashMap<>();
            for(int i=2;i<lines.length;i++) {
                if(lines[i].isBlank())continue;
                if(lines[i].length()>200 || scores.size()>=2_000_000)throw new IOException("EPSS record budget exceeded");
                String[] fields=lines[i].split(",",-1);
                if(fields.length!=3 || !fields[0].matches("CVE-[0-9]{4}-[0-9]{4,}"))throw new IllegalArgumentException("Invalid CVE row");
                double probability=Double.parseDouble(fields[1]),percentile=Double.parseDouble(fields[2]);
                if(!Double.isFinite(probability) || !Double.isFinite(percentile) || probability<0 || probability>1 || percentile<0 || percentile>1)
                    throw new IllegalArgumentException("Invalid probability");
                if(scores.putIfAbsent(fields[0],new Score(probability,percentile))!=null)throw new IllegalArgumentException("Duplicate CVE row");
            }
            if(scores.isEmpty())throw new IllegalArgumentException("Empty EPSS snapshot");
            return new Snapshot(model,published,Map.copyOf(scores));
        } catch(RuntimeException invalid) { throw new IOException("Invalid EPSS daily snapshot",invalid); }
    }
}
