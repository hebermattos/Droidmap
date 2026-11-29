package com.netmap.android;

import java.io.*;import java.util.StringJoiner;import javax.xml.parsers.*;import org.w3c.dom.*;

/** Parses bounded Nmap XML into Snifkit evidence without trusting external entity content. */
final class NmapXmlParser {
    static void parse(String xml,DeviceEvidence evidence)throws Exception{
        Document doc=parseDocument(xml);NodeList hosts=doc.getElementsByTagName("host");
        for(int i=0;i<hosts.getLength();i++){Element host=(Element)hosts.item(i);String ip="";NodeList addresses=host.getElementsByTagName("address");
            for(int j=0;j<addresses.getLength();j++){Element a=(Element)addresses.item(j);String type=a.getAttribute("addrtype");if("ipv4".equals(type)||"ipv6".equals(type)){ip=a.getAttribute("addr");break;}}
            ip=evidence.resolveHost(ip);if(ip==null||ip.isEmpty())continue;NodeList names=host.getElementsByTagName("hostname");if(names.getLength()>0)evidence.add(ip,"Nmap","dnsHostname",((Element)names.item(0)).getAttribute("name"));
            for(int j=0;j<addresses.getLength();j++) {
                Element address=(Element)addresses.item(j);
                if(!"mac".equals(address.getAttribute("addrtype"))) continue;
                String mac=MacAddresses.normalize(address.getAttribute("addr"));
                if(!mac.isEmpty()) evidence.add(ip,"Nmap","macAddress",mac);
            }
            NodeList ports=host.getElementsByTagName("port");int filteredCount=0;StringJoiner filteredDetails=new StringJoiner(", ");
            for(int j=0;j<ports.getLength();j++){Element port=(Element)ports.item(j);NodeList states=port.getElementsByTagName("state");if(states.getLength()==0)continue;
            Element state=(Element)states.item(0);
            if("filtered".equals(state.getAttribute("state")) && "tcp".equals(port.getAttribute("protocol"))) {
                filteredCount++;
                if(filteredCount<=12) {
                    String reason=state.getAttribute("reason");
                    filteredDetails.add(port.getAttribute("portid")+"/tcp"+(reason.isEmpty()?"":" ("+reason+")"));
                }
                continue;
            }
            if(!"open".equals(state.getAttribute("state")))continue;String number=port.getAttribute("portid");evidence.add(ip,"Nmap","openPort",number+"/"+port.getAttribute("protocol"));NodeList services=port.getElementsByTagName("service");if(services.getLength()==0)continue;Element service=(Element)services.item(0);String name=service.getAttribute("name"),product=service.getAttribute("product"),version=service.getAttribute("version");if("http".equals(name)&&"ssl".equals(service.getAttribute("tunnel")))name="https";if(!name.isEmpty())evidence.add(ip,"Nmap service "+number,"serviceName",name);if("table".equals(service.getAttribute("method")))evidence.add(ip,"Nmap service "+number,"identificationMethod","table");if("tcpwrapped".equals(name))evidence.add(ip,"Nmap service "+number,"identification","Unidentified service: TCP accepted then closed; protocol not confirmed");String banner=(product+" "+version).trim();if(!banner.isEmpty())evidence.add(ip,"Nmap service "+number,"banner",banner);}
            if(filteredCount>0) evidence.add(ip,"Nmap","filteredPorts",filteredCount+" TCP filtered: "+filteredDetails.toString()+(filteredCount>12?", ...":"")+". No confirmed-open service; reason may indicate firewall or no response.");
        }
    }
    static void parseVulnerabilities(String xml,DeviceEvidence evidence,java.util.Collection<Integer> targetPorts)throws Exception{
        Document doc=parseDocument(xml);NodeList hosts=doc.getElementsByTagName("host");
        for(int i=0;i<hosts.getLength();i++){Element host=(Element)hosts.item(i);String ip="";NodeList addresses=host.getElementsByTagName("address");for(int j=0;j<addresses.getLength();j++){Element a=(Element)addresses.item(j);String type=a.getAttribute("addrtype");if("ipv4".equals(type)||"ipv6".equals(type)){ip=a.getAttribute("addr");break;}}ip=evidence.resolveHost(ip);if(ip==null||ip.isEmpty())continue;
            boolean eligible=false;
            NodeList ports=host.getElementsByTagName("port");
            for(int j=0;j<ports.getLength();j++) {
                Element port=(Element)ports.item(j);
                if(!"tcp".equals(port.getAttribute("protocol"))) continue;
                String number=port.getAttribute("portid");
                int portNumber;
                try {portNumber=Integer.parseInt(number);}catch(NumberFormatException invalid){continue;}
                if(portNumber<1||portNumber>65535||!targetPorts.contains(portNumber)) continue;
                NodeList states=port.getElementsByTagName("state");
                if(states.getLength()==0||!"open".equals(((Element)states.item(0)).getAttribute("state"))) continue;
                eligible=true;
                NodeList services=port.getElementsByTagName("service");
                if(services.getLength()>0) evidence.add(ip,"Nmap vulnerabilities","port "+number+" • service",((Element)services.item(0)).getAttribute("name"));
                recordScripts(port.getElementsByTagName("script"),ip,"port "+number,evidence);
            }
            // Host scripts (for example SMB checks) do not report a specific result port.
            if(eligible) {
                NodeList hostScripts=host.getElementsByTagName("hostscript");
                for(int j=0;j<hostScripts.getLength();j++)
                    recordScripts(((Element)hostScripts.item(j)).getElementsByTagName("script"),ip,"host-level",evidence);
            }
        }

    }
    static void requireFinished(String xml)throws Exception {
        Document doc=parseDocument(xml);
        NodeList finished=doc.getElementsByTagName("finished");
        if(finished.getLength()!=1||!"success".equals(((Element)finished.item(0)).getAttribute("exit")))
            throw new IOException("Nmap XML has no successful completion marker");
    }
    private static Document parseDocument(String xml)throws Exception {
        if(xml==null||xml.length()>1024*1024)throw new IOException("Nmap XML is missing or too large");
        // Android's factory does not support the Xerces DTD/entity feature flags.
        // Nmap emits this bare declaration; reject all other declarations before parsing.
        xml=xml.replace("<!DOCTYPE nmaprun>","");
        if(xml.contains("<!DOCTYPE")||xml.contains("<!ENTITY"))
            throw new org.xml.sax.SAXException("Nmap XML must not contain DTD or entity declarations");
        DocumentBuilderFactory factory=DocumentBuilderFactory.newInstance();
        factory.setNamespaceAware(false);
        factory.setValidating(false);
        DocumentBuilder builder=factory.newDocumentBuilder();
        builder.setEntityResolver((publicId,systemId)->{
            throw new org.xml.sax.SAXException("External XML entities are forbidden");
        });
        Document document=builder.parse(new ByteArrayInputStream(xml.getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        if(document.getDocumentElement()==null||!"nmaprun".equals(document.getDocumentElement().getTagName()))
            throw new org.xml.sax.SAXException("Expected an Nmap XML response");
        return document;
    }

    private static void recordScripts(NodeList scripts,String ip,String scope,DeviceEvidence evidence) {
        for(int k=0;k<scripts.getLength();k++) {
            Element script=(Element)scripts.item(k);
            String id=script.getAttribute("id"),output=script.getAttribute("output");
            if(!id.isEmpty()&&!output.isEmpty()) evidence.add(ip,"Nmap vulnerabilities",scope+" • "+id,output);
        }
    }

}
