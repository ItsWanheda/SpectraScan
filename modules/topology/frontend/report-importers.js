// UI-05 — explicit, offline report-format detection and adapters.
// Every adapter normalizes into the native report-v1 intermediate contract before graph construction.
const REPORT_IMPORT_MAX_BYTES=32*1024*1024;
const REPORT_IMPORT_MAX_ROWS=200000;
function reportImporterObject(value){return value!==null&&typeof value==="object"&&!Array.isArray(value);}
function reportImporterText(value,max=500){return typeof value==="string"?value.trim().slice(0,max):"";}
function reportImporterNative(value){
 if(!reportImporterObject(value))return false;
 const schema=typeof value.schema==="string"?value.schema:
  reportImporterObject(value.report_schema)?String(value.report_schema.name||"")+"/"+String(value.report_schema.version||""):"";
 return schema==="spectrascan-report/1.0.0"||schema==="spectrascan-report/1.0"||
  (value.report_schema?.name==="spectrascan-report"&&["1.0.0","1.0"].includes(String(value.report_schema.version)));
}
function reportImporterIpv4(value){
 const parts=String(value||"").split(".");
 if(parts.length!==4||parts.some(part=>!/^\d{1,3}$/.test(part)||Number(part)>255))return null;
 return{family:4,bits:32,value:parts.reduce((result,part)=>(result<<8n)|BigInt(Number(part)),0n)};
}
function reportParseIpAddress(value){
 let text=String(value??"").trim().toLowerCase();
 if(!text)return null;
 if(!text.includes(":"))return reportImporterIpv4(text);
 const zone=text.indexOf("%");if(zone>=0){if(!/^[a-z0-9_.-]{1,64}$/i.test(text.slice(zone+1)))return null;text=text.slice(0,zone);}
 if(text.includes(".")){
  const split=text.lastIndexOf(":");if(split<0)return null;
  const ipv4=reportImporterIpv4(text.slice(split+1));if(!ipv4)return null;
  const high=Number((ipv4.value>>16n)&65535n).toString(16),low=Number(ipv4.value&65535n).toString(16);
  text=text.slice(0,split+1)+high+":"+low;
 }
 const compressed=text.includes("::");
 if((text.match(/::/g)||[]).length>1)return null;
 let parts;
 if(compressed){
  const halves=text.split("::"),left=halves[0]?halves[0].split(":"):[],right=halves[1]?halves[1].split(":"):[];
  const zeroCount=8-left.length-right.length;if(zeroCount<1)return null;
  parts=[...left,...Array(zeroCount).fill("0"),...right];
 }else parts=text.split(":");
 if(parts.length!==8||parts.some(part=>!/^[0-9a-f]{1,4}$/.test(part)))return null;
 let result=0n;for(const part of parts)result=(result<<16n)|BigInt(parseInt(part,16));
 return{family:6,bits:128,value:result};
}
function reportNormalizeIpAddress(value){
 const parsed=reportParseIpAddress(value);if(!parsed)return null;
 if(parsed.family===4)return [24n,16n,8n,0n].map(shift=>String(Number((parsed.value>>shift)&255n))).join(".");
 const words=[];for(let shift=112n;shift>=0n;shift-=16n)words.push(Number((parsed.value>>shift)&65535n));
 let bestStart=-1,bestLength=0;
 for(let index=0;index<8;){
  if(words[index]!==0){index++;continue;}
  let end=index;while(end<8&&words[end]===0)end++;
  if(end-index>bestLength&&end-index>=2){bestStart=index;bestLength=end-index;}
  index=end;
 }
 if(bestStart<0)return words.map(word=>word.toString(16)).join(":");
 const left=words.slice(0,bestStart).map(word=>word.toString(16)).join(":");
 const right=words.slice(bestStart+bestLength).map(word=>word.toString(16)).join(":");
 return left+"::"+right;
}
function reportIsValidCidr(cidr){
 const parts=String(cidr||"").trim().split("/");
 if(parts.length!==2||!/^\d{1,3}$/.test(parts[1]))return false;
 if(parts[0].includes("%"))return false;
 const network=reportParseIpAddress(parts[0]),prefix=Number(parts[1]);
 return !!network&&Number.isInteger(prefix)&&prefix>=0&&prefix<=network.bits;
}
function reportIpInCidr(address,cidr){
 const parts=String(cidr||"").trim().split("/");
 if(parts.length!==2||!/^\d{1,3}$/.test(parts[1]))return false;
 const ip=reportParseIpAddress(address),network=reportParseIpAddress(parts[0]),prefix=Number(parts[1]);
 if(!ip||!network||ip.family!==network.family||!reportIsValidCidr(cidr)||!Number.isInteger(prefix)||prefix<0||prefix>network.bits)return false;
 const shift=BigInt(network.bits-prefix);
 return shift===0n?ip.value===network.value:(ip.value>>shift)===(network.value>>shift);
}
function reportImporterMasscan(value){
 const rows=Array.isArray(value)?value:
  (reportImporterObject(value)&&Array.isArray(value.masscan_results)?value.masscan_results:null);
 if(!rows)throw new Error("JSON is not a recognized Masscan JSON array.");
 const hosts=new Map();let skipped=0;
 for(const row of rows){
  if(!reportImporterObject(row)){skipped++;continue;}
  const address=reportNormalizeIpAddress(reportImporterText(row.ip||row.address,200));if(!address){skipped++;continue;}
  let host=hosts.get(address.toLowerCase());if(!host){host={ip:address,hostname:"",services:[]};hosts.set(address.toLowerCase(),host);}
  const ports=Array.isArray(row.ports)?row.ports:[];
  for(const port of ports){
   if(!reportImporterObject(port)){skipped++;continue;}
   const number=Number(port.port),protocol=reportImporterText(port.proto||port.protocol||"tcp",12).toLowerCase();
   if(!Number.isInteger(number)||number<1||number>65535||!["tcp","udp","sctp"].includes(protocol)){skipped++;continue;}
   const status=reportImporterText(port.status||"open",24).toLowerCase();
   if(status!=="open"&&status!=="open|filtered")continue;
   const service=reportImporterObject(port.service)?port.service:{};
   host.services.push({port:number,protocol,name:reportImporterText(service.name||service.service||"unknown",100),
    state:status,banner:reportImporterText(service.banner||service.product||"",500)});
  }
 }
 if(!hosts.size)throw new Error("Masscan JSON contains no usable IP-address records.");
 return{report:{schema:"spectrascan-report/1.0.0",report_schema:{name:"spectrascan-report",version:"1.0.0"},
  module:"Masscan JSON import",scan_id:"masscan-import-"+Date.now().toString(36),
  hosts:[...hosts.values()]},format:"Masscan JSON",warnings:skipped?[(skipped+" malformed record(s) were skipped.")]:[]};
}
function reportImporterNmapXml(text){
 if(/<!\s*(?:DOCTYPE|ENTITY)\b/i.test(text))throw new Error("Nmap XML with document type or entity declarations is not accepted.");
 if(typeof DOMParser!=="function")throw new Error("This browser does not provide an XML parser.");
 const doc=new DOMParser().parseFromString(text,"application/xml");
 if(doc.querySelector("parsererror")||doc.documentElement?.localName!=="nmaprun")
  throw new Error("The XML file is not a valid Nmap nmaprun document.");
 const hosts=[];let skipped=0;
 for(const element of Array.from(doc.querySelectorAll("host"))){
  const addresses=Array.from(element.querySelectorAll("address"));
  const addressNode=addresses.find(item=>["ipv4","ipv6"].includes((item.getAttribute("addrtype")||"").toLowerCase()));
  const address=reportNormalizeIpAddress(reportImporterText(addressNode?.getAttribute("addr"),200));
  if(!address){skipped++;continue;}
  const hostname=reportImporterText(element.querySelector("hostnames hostname")?.getAttribute("name"),300);
  const status=reportImporterText(element.querySelector("status")?.getAttribute("state"),24)||"unknown";
  const services=[];
  for(const portElement of Array.from(element.querySelectorAll("ports > port"))){
   const state=reportImporterText(portElement.querySelector("state")?.getAttribute("state"),24)||"unknown";
   if(state!=="open"&&state!=="open|filtered")continue;
   const port=Number(portElement.getAttribute("portid")),protocol=reportImporterText(portElement.getAttribute("protocol")||"tcp",12).toLowerCase();
   if(!Number.isInteger(port)||port<1||port>65535||!["tcp","udp","sctp"].includes(protocol)){skipped++;continue;}
   const service=portElement.querySelector("service");
   const name=reportImporterText(service?.getAttribute("name")||"unknown",100);
   const product=reportImporterText(service?.getAttribute("product"),120),version=reportImporterText(service?.getAttribute("version"),80);
   services.push({port,protocol,name,state,banner:[product,version].filter(Boolean).join(" ")});
  }
  hosts.push({ip:address,hostname,services,status,os:reportImporterText(element.querySelector("osmatch")?.getAttribute("name"),200)});
 }
 if(!hosts.length)throw new Error("Nmap XML contains no hosts with usable IPv4 or IPv6 addresses.");
 const scripts=doc.querySelectorAll("script").length;
 const warnings=[];
 if(skipped)warnings.push(skipped+" malformed host or port record(s) were skipped.");
 if(scripts)warnings.push("Nmap script output was not imported as security findings; review the original Nmap report separately.");
 return{report:{schema:"spectrascan-report/1.0.0",report_schema:{name:"spectrascan-report",version:"1.0.0"},
  module:"Nmap XML import",scan_id:"nmap-import-"+Date.now().toString(36),hosts},
  format:"Nmap XML",warnings};
}
function reportImporterCsvMatrix(text){
 const rows=[];let row=[],cell="",quoted=false,afterQuote=false;
 const finishRow=()=>{
  row.push(cell);if(row.some(value=>value.trim()))rows.push(row);
  row=[];cell="";
  if(rows.length>REPORT_IMPORT_MAX_ROWS)throw new Error("CSV exceeds the 200,000-row import limit.");
 };
 for(let index=0;index<text.length;index++){
  const char=text[index];
  if(quoted){
   if(char==='"'&&text[index+1]==='"'){cell+='"';index++;}
   else if(char==='"'){quoted=false;afterQuote=true;}
   else cell+=char;
   continue;
  }
  if(afterQuote){
   if(char===","){row.push(cell);cell="";afterQuote=false;continue;}
   if(char==="\n"||char==="\r"){
    if(char==="\r"&&text[index+1]==="\n")index++;
    finishRow();afterQuote=false;continue;
   }
   if(char===" "||char==="\t")continue;
   throw new Error("CSV contains characters after a closing quoted field.");
  }
  if(char==='"'){
   if(cell.length)throw new Error("CSV contains a quote inside an unquoted field.");
   quoted=true;
  }else if(char===","){row.push(cell);cell="";}
  else if(char==="\n"||char==="\r"){
   if(char==="\r"&&text[index+1]==="\n")index++;
   finishRow();
  }else cell+=char;
 }
 if(quoted)throw new Error("CSV ends inside a quoted field.");
 row.push(cell);if(row.some(value=>value.trim()))rows.push(row);
 if(rows.length<2)throw new Error("CSV needs a header row and at least one data row.");
 if(rows.length>REPORT_IMPORT_MAX_ROWS)throw new Error("CSV exceeds the 200,000-row import limit.");
 return rows;
}
function reportImporterCsv(text){
 const matrix=reportImporterCsvMatrix(text),headers=matrix.shift().map((value,index)=>value.replace(/^\uFEFF/,"").trim().toLowerCase().replace(/[\s-]+/g,"_")||"column_"+index);
 const indexOf=names=>headers.findIndex(value=>names.includes(value));
 const addressIndex=indexOf(["ip","ip_address","ipv4","ipv6","address","host","target"]);
 if(addressIndex<0)throw new Error("CSV needs an IP/address/host/target column.");
 const hostnameIndex=indexOf(["hostname","host_name","name"]),portIndex=indexOf(["port","port_number"]);
 const protocolIndex=indexOf(["protocol","proto","transport"]),serviceIndex=indexOf(["service","service_name"]);
 const stateIndex=indexOf(["state","status"]),osIndex=indexOf(["os","operating_system"]);
 const macIndex=indexOf(["mac","mac_address"]),known=new Set([addressIndex,hostnameIndex,portIndex,protocolIndex,serviceIndex,stateIndex,osIndex,macIndex].filter(index=>index>=0));
 const unknown=headers.filter((_,index)=>!known.has(index)),hosts=new Map();let skipped=0;
 for(const cells of matrix){
  if(cells.length>headers.length){skipped++;continue;}
  const valueAt=index=>index<0?"":String(cells[index]??"").trim(),address=reportNormalizeIpAddress(valueAt(addressIndex));
  if(!address){skipped++;continue;}
  let host=hosts.get(address.toLowerCase());
  if(!host){host={ip:address,hostname:valueAt(hostnameIndex),os:valueAt(osIndex),mac:valueAt(macIndex),services:[]};hosts.set(address.toLowerCase(),host);}
  const portText=valueAt(portIndex);
  if(portText){
   const port=Number(portText),protocol=(valueAt(protocolIndex)||"tcp").toLowerCase();
   if(!Number.isInteger(port)||port<1||port>65535||!["tcp","udp","sctp"].includes(protocol)){skipped++;continue;}
   host.services.push({port,protocol,name:valueAt(serviceIndex)||"unknown",state:valueAt(stateIndex)||"unknown"});
  }
 }
 if(!hosts.size)throw new Error("CSV contains no usable host records.");
 const warnings=[];
 if(skipped)warnings.push(skipped+" rows without a valid address or service record were skipped.");
 if(unknown.length)warnings.push("Unmapped CSV columns: "+unknown.slice(0,12).join(", ")+(unknown.length>12?"…":"")+".");
 return{report:{schema:"spectrascan-report/1.0.0",report_schema:{name:"spectrascan-report",version:"1.0.0"},
  module:"Structured CSV import",scan_id:"csv-import-"+Date.now().toString(36),hosts:[...hosts.values()]},
  format:"Structured CSV",warnings};
}
async function parseReportImportFile(file){
 if(!file)throw new Error("Choose a report file first.");
 if(!Number.isFinite(file.size)||file.size<0||file.size>REPORT_IMPORT_MAX_BYTES)
  throw new Error("Report exceeds the 32 MiB import limit.");
 const text=await file.text();
 if(text.length>REPORT_IMPORT_MAX_BYTES)throw new Error("Decoded report exceeds the 32 MiB import limit.");
 const name=String(file.name||"").toLowerCase(),trimmed=text.trim();
 if(name.endsWith(".xml")||/^\s*(?:<\?xml[^>]*>\s*)?<nmaprun\b/i.test(trimmed))return reportImporterNmapXml(text);
 if(name.endsWith(".csv")||String(file.type||"").toLowerCase().includes("csv"))return reportImporterCsv(text);
 let parsed;
 try{parsed=JSON.parse(text);}catch(error){throw new Error("Unrecognized report file. Supported formats: SpectraScan report-v1 JSON, Nmap XML, Masscan JSON and structured CSV.");}
 if(reportImporterNative(parsed))return{report:parsed,format:"SpectraScan report-v1",warnings:[]};
 if(Array.isArray(parsed)||(reportImporterObject(parsed)&&Array.isArray(parsed.masscan_results)))return reportImporterMasscan(parsed);
 throw new Error("Unsupported JSON report schema. Supported formats: SpectraScan report-v1 JSON and Masscan JSON.");
}
