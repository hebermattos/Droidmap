package com.netmap.android;

import org.junit.Test;
import static org.junit.Assert.*;
import java.util.*;
import org.json.*;

public class AnalysisReliabilityTest {
    @Test public void emptyAndUnfinishedXmlRejected() throws Exception {
        DeviceEvidence evidence=new DeviceEvidence(List.of("192.168.1.10"));
        try { NmapXmlParser.parseVulnerabilities("",evidence,List.of(80)); fail(); }
        catch(org.xml.sax.SAXException expected) { }
        try { NmapXmlParser.requireFinished("<nmaprun/>"); fail(); }
        catch(java.io.IOException expected) { }
        NmapXmlParser.requireFinished("<nmaprun><runstats><finished exit=\"success\"/></runstats></nmaprun>");
    }
    @Test public void webProtocolRequiresEvidenceAndPreservesScope() {
        List<DeviceEvidence.Observation> observations=new ArrayList<>(List.of(
            new DeviceEvidence.Observation("Nmap","openPort","80/tcp"),
            new DeviceEvidence.Observation("Nmap service 80","serviceName","http"),
            new DeviceEvidence.Observation("Nmap service 80","identificationMethod","table")));
        assertEquals("",WebEndpoints.scheme(observations,80));
        observations.add(new DeviceEvidence.Observation("HTTP tcp/80","httpTitle","Example"));
        assertEquals("http",WebEndpoints.scheme(observations,80));
        assertEquals("http://[fe80::1%25wlan0]:80/",WebEndpoints.url("http","fe80::1%wlan0",80));
    }
    @Test public void findingsDistinguishEvidenceFromErrors() {
        assertTrue(new ReportPresentation.Finding("test","port 80","State: VULNERABLE").alert);
        assertFalse(new ReportPresentation.Finding("test","port 80","State: NOT VULNERABLE").alert);
        assertFalse(new ReportPresentation.Finding("test","port 80","ERROR: VULNERABLE check failed").alert);
        assertFalse(new ReportPresentation.Finding("test","port 80","POSSIBLY VULNERABLE").alert);
    }
    @Test public void partialStatusAndHttpxFailureVisible() throws Exception {
        assertEquals(ReportPresentation.Status.PARTIAL,ReportPresentation.status("Partial: script failed"));
        assertEquals("partial",SessionAnalyses.status("nuclei",List.of(
            new DeviceEvidence.Observation("Nuclei","endpoint:80","http • partial • 21 configured templates")),false));
        JSONObject device=new JSONObject().put("ip","192.168.1.10").put("evidence",new JSONArray().put(
            new JSONObject().put("source","HTTPX tcp/80").put("field","scanStatus").put("value","failed")));
        assertTrue(new ReportPresentation.Device(device,Collections.emptyMap()).hasFailures());
    }
}
