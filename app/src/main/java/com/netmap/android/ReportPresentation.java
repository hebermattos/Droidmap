package com.netmap.android;

import org.json.*;
import java.util.*;

/** Shared report semantics for cards, filters and the readable full report. */
final class ReportPresentation {
    enum Status {
        COMPLETED("Completed"), PARTIAL("Partial"), RUNNING("Running"), FAILED("Failed"), CANCELLED("Cancelled"), NOT_RUN("Not executed"), UNKNOWN("Unknown");
        final String label;
        Status(String label){this.label=label;}
    }
    enum Filter {
        ALL("All"), ALERTS("Vulnerabilities"), FAILURES("Failures");
        final String label;
        Filter(String label){this.label=label;}
    }
    static final class Finding {
        final String title, scope, evidence, assessment, action, source;
        final boolean alert;
        Finding(String title,String scope,String evidence) {
            this("Nmap",title,scope,evidence);
        }
        Finding(String source,String title,String scope,String evidence) {
            this.source=source;this.title=title;this.scope=scope;this.evidence=evidence;
            String upper=evidence.toUpperCase(Locale.ROOT);
            boolean negative=java.util.regex.Pattern.compile("(?:^|\\bSTATE:\\s*)(?:NOT VULNERABLE|NOT_VULNERABLE)\\b").matcher(upper).find();
            boolean review=upper.startsWith("REVIEW:")||upper.startsWith("LIKELY VULNERABLE")||upper.startsWith("STATE: LIKELY VULNERABLE");
            boolean uncertain=upper.contains("ERROR")||upper.contains("TIMED OUT")||upper.contains("COULD NOT")||upper.contains("FAILED")||upper.contains("POSSIBLY VULNERABLE");
            boolean reported=!negative&&!uncertain&&java.util.regex.Pattern.compile("(?:^|\\bSTATE:\\s*)VULNERABLE\\b").matcher(upper).find();
            alert=reported||(!negative&&review&&(!uncertain||source.equals("Protocol")));
            assessment=negative?"No vulnerability reported by this check":reported?"Reported vulnerable — confirmation required":alert?"Alert — review required":uncertain?"Inconclusive check":"Informational result";
            action=reported||alert?"Verify the evidence against the vendor advisory. If confirmed, update or restrict the affected service.":uncertain?"Check the diagnostic log and rerun this check.":"Review the evidence; this result is not a complete security assessment.";
        }
    }
    static final class Device {
        final JSONObject json;
        final String ip, name;
        final SortedSet<Integer> ports=new TreeSet<>();
        final Map<Integer,String> services=new HashMap<>(), versions=new HashMap<>();
        final List<JSONObject> evidence=new ArrayList<>();
        final List<Finding> findings=new ArrayList<>();
        final Status serviceStatus,vulnerabilityStatus,nucleiStatus;
        final boolean httpxFailure;
        final String serviceMessage,vulnerabilityMessage,serviceOutput,vulnerabilityOutput;
        Device(JSONObject json,Map<String,Set<Integer>> open) {
            this.json=json;ip=json.optString("ip");
            String reported=json.optString("reportedName");
            name=reported.isEmpty()?json.optString("dnsHostname"):reported;
            ports.addAll(open.getOrDefault(ip,Collections.emptySet()));
            JSONArray items=json.optJSONArray("evidence");
            String service="",vulnerability="",serviceLog="",vulnerabilityLog="";
            boolean hasServiceEvidence=false,hasVulnerabilityEvidence=false,hasNucleiFindings=false;
            boolean webFailure=false;
            List<Status> nucleiEndpoints=new ArrayList<>();
            if(items!=null)for(int i=0;i<items.length();i++) {
                JSONObject item=items.optJSONObject(i);if(item==null)continue;evidence.add(item);
                String source=item.optString("source"),field=item.optString("field"),value=item.optString("value");
                if(source.startsWith("HTTPX tcp/")&&field.equals("scanStatus")&&isFailure(status(value)))webFailure=true;
                if(source.equals("Nmap")) {
                    if(field.equals("scanStatus"))service=value;
                    if(field.equals("outputFile"))serviceLog=value;
                    if(field.equals("openPort")&&value.endsWith("/tcp")){addPort(ports,value.substring(0,value.length()-4));hasServiceEvidence=true;}
                }
                if(source.startsWith("Nmap service "))try {
                    hasServiceEvidence=true;
                    int port=Integer.parseInt(source.substring("Nmap service ".length()));
                    if(field.equals("serviceName"))services.put(port,value);
                    if(field.equals("banner"))versions.put(port,value);
                } catch(NumberFormatException ignored) { }
                if(source.equals("Nuclei") && field.startsWith("finding:")) {
                    String[] parts=field.split(":",3);
                    if(parts.length==3) {findings.add(new Finding("Nuclei",parts[2],parts[1].equals("host")?"host-level":"port "+parts[1],value));hasNucleiFindings=true;}
                }
                if(source.equals("Nuclei") && field.startsWith("endpoint:")) {
                    String[] parts=value.split(" • ");
                    String endpoint=parts.length>1?parts[1].trim():"";
                    nucleiEndpoints.add(endpoint.equals("incomplete")?Status.FAILED:status(endpoint));
                }
                if(source.equals("Nmap vulnerabilities")) {
                    if(field.equals("scanStatus"))vulnerability=value;
                    else if(field.equals("outputFile"))vulnerabilityLog=value;
                    else if(field.startsWith("port ")||field.startsWith("host-level")) {
                        int separator=field.indexOf(" • ");
                        if(separator>=0&&!field.endsWith(" • service")){findings.add(new Finding(field.substring(separator+3),field.substring(0,separator),value));hasVulnerabilityEvidence=true;}
                    }
                }
            }
            JSONArray analysis=json.optJSONArray("analysisFindings");
            if(analysis!=null)for(int i=0;i<analysis.length();i++) {
                String finding=analysis.optString(i);
                if(finding.startsWith("Review:"))findings.add(new Finding("Protocol", "Protocol warning","Device",finding));
            }
            httpxFailure=webFailure;
            serviceMessage=service;vulnerabilityMessage=vulnerability;
            serviceStatus=service.isEmpty()&&(!serviceLog.isEmpty()||hasServiceEvidence)?Status.UNKNOWN:status(service);
            vulnerabilityStatus=vulnerability.isEmpty()&&(!vulnerabilityLog.isEmpty()||hasVulnerabilityEvidence)?Status.UNKNOWN:status(vulnerability);
            serviceOutput=serviceLog;vulnerabilityOutput=vulnerabilityLog;
            nucleiStatus=nucleiEndpoints.contains(Status.FAILED)?Status.FAILED
                    :nucleiEndpoints.contains(Status.PARTIAL)?Status.PARTIAL
                    :nucleiEndpoints.contains(Status.CANCELLED)?Status.CANCELLED
                    :nucleiEndpoints.contains(Status.RUNNING)?Status.RUNNING
                    :nucleiEndpoints.contains(Status.UNKNOWN)||nucleiEndpoints.contains(Status.NOT_RUN)?Status.UNKNOWN
                    :!nucleiEndpoints.isEmpty()?Status.COMPLETED:hasNucleiFindings?Status.UNKNOWN:Status.NOT_RUN;
        }
        private static final Set<String> IDENTITY_FIELDS=new HashSet<>(Arrays.asList(
                "friendlyName","netbiosName","dnsHostname","manufacturer","modelName","modelHint",
                "reportedMac","identificationStatus","probeCoverage"));
        static boolean identityEvidence(JSONObject item) {return IDENTITY_FIELDS.contains(item.optString("field"));}
        static boolean additionalEvidence(JSONObject item) {
            String source=item.optString("source");
            return !source.startsWith("Nmap")&&!source.equals("Nuclei")
                    &&!item.optString("field").equals("outputFile")&&!identityEvidence(item);
        }
        String portLine(int port) {
            String version=versions.getOrDefault(port,"");
            return port+"/TCP · "+services.getOrDefault(port,"Service not identified")
                    +(version.isEmpty()?"":" · "+version);
        }
        /** Links require an open endpoint plus HTTP evidence, never a port-number guess. */
        SortedSet<String> webLinks() {
            SortedSet<String> links=new TreeSet<>();
            String host=ip;
            try { IpAddresses.literal(host); } catch(Exception invalid) { return links; }
            String zone=IpAddresses.zoneSuffix(host);
            if(!zone.isEmpty()&&!zone.substring(1).matches("[A-Za-z0-9_.-]+"))return links;
            if(ScanPlan.isIpv6(host))host="["+ScanPlan.stripZone(host)+(zone.isEmpty()?"":"%25"+zone.substring(1))+"]";
            for(Map.Entry<Integer,String> entry:services.entrySet()) {
                String service=entry.getValue().toLowerCase(Locale.ROOT);
                if(service.equals("http")||service.equals("http-proxy")||service.equals("http-alt"))
                    addWebLink(links,host,entry.getKey(),"http");
                if(service.equals("https")||service.equals("ssl/http")||service.equals("https-alt"))
                    addWebLink(links,host,entry.getKey(),"https");
            }
            for(JSONObject item:evidence) {
                String source=item.optString("source"),field=item.optString("field");
                if(!(field.equals("server")||field.equals("httpTitle")||field.equals("webUrl")))continue;
                String scheme=source.startsWith("HTTP tcp/")?"http":source.startsWith("HTTPS tcp/")?"https":"";
                if(scheme.isEmpty())continue;
                try {addWebLink(links,host,Integer.parseInt(source.substring(source.indexOf('/')+1)),scheme);}
                catch(NumberFormatException invalid) { /* Ignore malformed stored evidence. */ }
            }
            return links;
        }
        private void addWebLink(Set<String> links,String host,int port,String scheme) {
            if(!ports.contains(port))return;
            boolean standard=scheme.equals("http")?port==80:port==443;
            links.add(scheme+"://"+host+(standard?"":":"+port)+"/");
        }
        boolean hasAlerts(){for(Finding finding:findings)if(finding.alert)return true;return false;}
        boolean hasFailures(){return httpxFailure||isFailure(serviceStatus)||isFailure(vulnerabilityStatus)||isFailure(nucleiStatus);}
        boolean matches(Filter filter){return filter==Filter.ALL||filter==Filter.ALERTS&&hasAlerts()||filter==Filter.FAILURES&&hasFailures();}
        String vulnerabilitySummary() {
            if(findings.stream().anyMatch(f->f.alert))return "Alerts reported — verification required";
            if(vulnerabilityStatus!=Status.COMPLETED&&nucleiStatus!=Status.COMPLETED)return vulnerabilityStatus==Status.NOT_RUN?nucleiStatus.label:vulnerabilityStatus.label;
            return "No vulnerability alerts reported; coverage is limited";
        }
    }
    final JSONObject json;
    final List<Device> devices=new ArrayList<>();
    ReportPresentation(JSONObject json) {
        this.json=json;
        Map<String,Set<Integer>> open=new HashMap<>();
        for(String key:Arrays.asList("checks","advertisedEndpointChecks")) {
            JSONArray checks=json.optJSONArray(key);
            if(checks==null)continue;
            for(int i=0;i<checks.length();i++) {
                JSONObject check=checks.optJSONObject(i);
                if(check!=null&&check.optString("state").equals("OPEN")) {
                    int port=check.optInt("port");
                    if(port>=1&&port<=65535)open.computeIfAbsent(check.optString("ip"),ignored->new TreeSet<>()).add(port);
                }
            }
        }
        JSONArray inventory=json.optJSONArray("devices");
        if(inventory!=null)for(int i=0;i<inventory.length();i++) {
            JSONObject device=inventory.optJSONObject(i);if(device!=null)devices.add(new Device(device,open));
        }
    }
    static void addPort(Set<Integer> ports,String value){try {int port=Integer.parseInt(value);if(port>=1&&port<=65535)ports.add(port);}catch(NumberFormatException ignored){}}
    static boolean isFailure(Status status){return status==Status.FAILED||status==Status.PARTIAL;}
    static Status status(String value) {
        String lower=value.toLowerCase(Locale.ROOT);
        if(lower.isEmpty())return Status.NOT_RUN;
        if(lower.contains("cancelled")||lower.contains("canceled"))return Status.CANCELLED;
        if(lower.startsWith("partial")||lower.startsWith("incomplete"))return Status.PARTIAL;
        if(lower.startsWith("failed"))return Status.FAILED;
        if(lower.startsWith("running"))return Status.RUNNING;
        if(lower.startsWith("completed")||lower.startsWith("command finished"))return Status.COMPLETED;
        if(lower.startsWith("skipped")||lower.startsWith("not executed")||lower.startsWith("disabled"))return Status.NOT_RUN;
        return Status.UNKNOWN;
    }
    static String friendlyError(String message) {
        String lower=message.toLowerCase(Locale.ROOT);
        if(lower.contains("cancelled"))return "The analysis was cancelled.";
        if(lower.contains("nse_main.lua"))return "Nmap could not start: a required script file is missing.";
        if(lower.contains("permission denied")||lower.contains("error=13"))return "Android denied permission to start Nmap or access its files.";
        if(lower.contains("timed out"))return "Nmap exceeded the analysis time limit.";
        if(lower.contains("xml"))return "Nmap returned a response that the app could not read.";
        if(lower.contains("cannot run program")||lower.contains("cannot execute")||lower.contains("exec format"))return "Nmap could not start on this device.";
        return "Nmap could not complete this analysis. Open the technical log for the exact error.";
    }
    String scanStatus() {
        if(json.optJSONArray("analysisRuns")!=null)return "Session results — see individual endpoint outcomes";
        if(json.optBoolean("cancelled"))return "Cancelled — partial results";
        if(json.optBoolean("partial"))return "In progress — partial results";
        if(json.optBoolean("networkChanged")||json.optString("identificationStatus").equals("partial")||json.has("identificationComplete")&&!json.optBoolean("identificationComplete")||json.has("tcpScanComplete")&&!json.optBoolean("tcpScanComplete"))return "Completed with partial results";
        return "Completed";
    }
    String scanDetails() {
        return "Target: "+json.optString("target")
                +"\nNmap services: "+profileCounts(false)+"\nNmap vulnerabilities: "+profileCounts(true)
                +"\nNuclei: "+nucleiCounts();
    }
    private String nucleiCounts() {
        Map<Status,Integer> counts=new EnumMap<>(Status.class);
        for(Device device:devices)if(device.nucleiStatus!=Status.NOT_RUN)counts.merge(device.nucleiStatus,1,Integer::sum);
        StringJoiner text=new StringJoiner(" · ");
        for(Status status:Status.values())if(counts.containsKey(status))text.add(counts.get(status)+" "+status.label.toLowerCase(Locale.ROOT));
        return text.length()==0?"No executions recorded":text.toString();
    }
    String summary() {
        int ports=0,alerts=0,failures=0;
        for(Device device:devices) {
            ports+=device.ports.size();if(device.hasAlerts())alerts++;if(device.hasFailures())failures++;
        }
        return scanStatus()+"\nTarget: "+json.optString("target")+"\nDevices: "+devices.size()+"\nOpen TCP endpoints: "+ports
            +"\nDevices with alerts: "+alerts+"\nDevices with tool failures: "+failures
            +"\nNmap services: "+profileCounts(false)+"\nNmap vulnerabilities: "+profileCounts(true)+"\nNuclei: "+nucleiCounts()
            +(json.optBoolean("nmapEnabled",true)?"":"\nNmap was disabled for this scan.");
    }
    private String profileCounts(boolean vulnerabilities) {
        Map<Status,Integer> counts=new EnumMap<>(Status.class);
        for(Device device:devices)counts.merge(vulnerabilities?device.vulnerabilityStatus:device.serviceStatus,1,Integer::sum);
        StringJoiner text=new StringJoiner(" · ");
        for(Status status:Status.values())if(counts.containsKey(status))text.add(counts.get(status)+" "+status.label.toLowerCase(Locale.ROOT));
        return text.length()==0?"No executions recorded":text.toString();
    }
    String fullText() {
        StringBuilder text=new StringBuilder("SCAN SUMMARY\n").append(summary()).append("\n");
        if(json.has("plannedChecks"))text.append("Selected-port checks: ").append(json.optInt("completedChecks")).append(" / ").append(json.optInt("plannedChecks")).append("\n");
        JSONArray attempts=SessionAnalyses.runs(json);
        if(attempts.length()>0)text.append("\nSESSION ANALYSES · latest attempt per tool/IP/port\n");
        for(int i=0;i<attempts.length();i++) {
            JSONObject attempt=attempts.optJSONObject(i);if(attempt==null)continue;
            text.append(attempt.optString("tool")).append(" · ").append(attempt.optString("ip"))
                    .append(":").append(attempt.optInt("port")).append(" · ").append(attempt.optString("status")).append("\n");
            JSONObject coverage=attempt.optJSONObject("coverage");
            if(coverage!=null) text.append("Coverage: ").append(coverage.optJSONArray("groups"))
                    .append(" · ").append(coverage.optInt("configuredTemplateCount"))
                    .append(" configured templates; individual successful check count unavailable.\n");
            for(DeviceEvidence.Observation item:SessionAnalyses.observations(attempt.optJSONArray("evidence")))
                if(item.field.equals("scanStatus")||item.field.equals("outputFile"))text.append(item.source).append(" · ").append(item.field).append(": ").append(item.value).append("\n");
        }
        for(Device device:devices) {
            text.append("\nDEVICE · ").append(device.ip).append(device.name.isEmpty()?"":" · "+device.name).append("\n")
                .append("Probable type: ").append(device.json.optString("probableType","Unknown")).append("\n")
                .append("Identity confidence: ").append(device.json.optString("identityConfidence","Unknown")).append("\n")
                .append("Nmap services: ").append(device.serviceStatus.label).append("\n")
                .append("Nuclei: ").append(device.nucleiStatus.label).append("\n")
                .append("Vulnerabilities: ").append(device.vulnerabilitySummary()).append("\n");
            for(String key:Arrays.asList("reportedManufacturer","reportedModel","dnsHostname"))if(!device.json.optString(key).isEmpty())text.append(label(key)).append(": ").append(device.json.optString(key)).append("\n");
            JSONArray macs=device.json.optJSONArray("macAddresses");
            if(macs!=null)for(int i=0;i<macs.length();i++) {
                JSONObject mac=macs.optJSONObject(i); if(mac==null)continue;
                text.append("MAC: ").append(mac.optString("address")).append(" · ").append(mac.optString("source")).append(" · ").append(mac.optString("kind")).append("\n");
                JSONObject match=mac.optJSONObject("macIdentification");
                if(match!=null)text.append(match.optString("summary")).append("\n");
            }
            for(String url:device.webLinks())text.append("Web interface: ").append(url).append("\n");
            text.append("\nPorts and services\n");
            if(device.ports.isEmpty())text.append("No open TCP ports observed.\n");
            for(int port:device.ports)text.append(device.portLine(port)).append("\n");
            text.append("\nFindings\n");
            if(device.findings.isEmpty())text.append((device.vulnerabilityStatus==Status.COMPLETED||device.nucleiStatus==Status.COMPLETED)?"No script findings reported; this does not prove absence of vulnerabilities.\n":"No vulnerability assessment completed for this device.\n");
            for(Finding finding:device.findings)text.append(finding.source).append(" · ").append(finding.title).append(" · ").append(finding.scope).append("\n").append(finding.assessment).append("\nEvidence: ").append(finding.evidence).append("\nSuggested action: ").append(finding.action).append("\n\n");
            if(device.serviceStatus==Status.FAILED)text.append("Service analysis: ").append(friendlyError(device.serviceMessage)).append("\n");
            if(device.vulnerabilityStatus==Status.FAILED)text.append("Vulnerability analysis: ").append(friendlyError(device.vulnerabilityMessage)).append("\n");
            if(device.nucleiStatus!=Status.NOT_RUN) {
                text.append("\nNuclei endpoint diagnostics\n");
                for(JSONObject item:device.evidence)if(item.optString("source").equals("Nuclei")&&item.optString("field").startsWith("endpoint:"))
                    text.append(item.optString("field")).append(": ").append(item.optString("value")).append("\n");
            }
            text.append("\nAdditional evidence\n");
            for(JSONObject item:device.evidence) {
                String source=item.optString("source"),field=item.optString("field");
                if(source.startsWith("Nmap")||source.equals("Nuclei")||field.equals("outputFile"))continue;
                text.append(source).append(" · ").append(label(field)).append(": ").append(item.optString("value")).append("\n");
            }
        }
        JSONArray notices=json.optJSONArray("identificationNotices");
        if(notices!=null&&notices.length()>0){text.append("\nSCAN NOTICES\n");for(int i=0;i<notices.length();i++)text.append(notices.optString(i)).append("\n");}
        if(json.has("historyComparison"))text.append("\nHISTORY COMPARISON\n").append(json.optString("historyComparison")).append("\n");
        return text.append("\nOpen ports do not establish vulnerabilities. Names and models are reported metadata; device types are inferred. Complete Nmap diagnostics are available in each device's technical log; JSON retains all evidence.\n").toString();
    }
    static String label(String field){String label=field.replaceAll("([a-z0-9])([A-Z])","$1 $2").replace('_',' ');return label.isEmpty()?"Observation":Character.toUpperCase(label.charAt(0))+label.substring(1);}
}

