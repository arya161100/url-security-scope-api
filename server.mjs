import http from 'node:http';
import dns from 'node:dns/promises';
import net from 'node:net';
const PORT=process.env.PORT||3000;
const PAY_TO='0xc3539FDe7AAE3A4c57D9f549061574179a27Ea67';
const ASSET='0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
const FACILITATOR='https://facilitator.payai.network';
const req={scheme:'exact',network:'eip155:8453',amount:'10000',asset:ASSET,payTo:PAY_TO,maxTimeoutSeconds:300,extra:{name:'USD Coin',version:'2'}};
function cors(res){res.setHeader('Access-Control-Allow-Origin','*');res.setHeader('Access-Control-Allow-Methods','GET,OPTIONS');res.setHeader('Access-Control-Allow-Headers','Content-Type,PAYMENT-SIGNATURE');res.setHeader('Access-Control-Expose-Headers','PAYMENT-REQUIRED,PAYMENT-RESPONSE');}
function json(res,code,obj,headers={}){cors(res);for(const[k,v]of Object.entries(headers))res.setHeader(k,v);res.writeHead(code,{'Content-Type':'application/json'});res.end(JSON.stringify(obj));}
function b64(o){return Buffer.from(JSON.stringify(o)).toString('base64');}
function challenge(url){return {x402Version:2,error:'Payment required',resource:{url,description:'URL security scope and risk analysis',mimeType:'application/json'},accepts:[req]};}
async function facilitator(path,payload){
 const r=await fetch(FACILITATOR+path,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({x402Version:2,paymentPayload:payload,paymentRequirements:req})});
 const body=await r.json().catch(()=>({}));return {status:r.status,body};
}
function privateIP(ip){
 if(net.isIPv4(ip)){const[a,b]=ip.split('.').map(Number);return a===10||a===127||a===0||(a===172&&b>=16&&b<=31)||(a===192&&b===168)||(a===169&&b===254);}
 return ip==='::1'||ip.toLowerCase().startsWith('fc')||ip.toLowerCase().startsWith('fd')||ip.toLowerCase().startsWith('fe80');
}
async function analyze(raw){
 let u;try{u=new URL(raw);}catch{return {error:'invalid_url'};}
 const findings=[];let score=100;
 const add=(points,code,message)=>{score-=points;findings.push({code,message,points});};
 if(u.protocol!=='https:')add(30,'not_https','URL does not use HTTPS');
 if(u.username||u.password)add(25,'embedded_credentials','URL contains embedded credentials');
 if(net.isIP(u.hostname))add(20,'ip_host','Hostname is a raw IP address');
 if(u.hostname.includes('xn--'))add(15,'punycode','Hostname uses punycode, verify for homograph risk');
 if(u.hostname.split('.').length>4)add(10,'many_subdomains','Hostname has many subdomain labels');
 if(u.hostname.length>50)add(10,'long_hostname','Hostname is unusually long');
 if(/login|verify|wallet|claim|airdrop|support/i.test(u.hostname+u.pathname))add(10,'sensitive_keywords','URL contains account or wallet related keywords');
 let addresses=[];
 if(!net.isIP(u.hostname)){try{const rec=await dns.lookup(u.hostname,{all:true});addresses=rec.map(x=>x.address);}catch{add(20,'dns_unresolved','Hostname did not resolve');}}
 else addresses=[u.hostname];
 if(addresses.some(privateIP))add(40,'private_address','Hostname resolves to a private or loopback address');
 score=Math.max(0,score);
 return {url:u.href,protocol:u.protocol,hostname:u.hostname,port:u.port||null,path:u.pathname,addresses,score,risk:score>=80?'low':score>=50?'medium':'high',findings,checkedAt:new Date().toISOString(),note:'Heuristic scope check only, not a vulnerability scan.'};
}
function openapi(origin){return {openapi:'3.1.0',info:{title:'URL Security Scope API',version:'1.0.0',description:'Heuristic URL risk and scope analysis paid per request with x402.'},servers:[{url:origin}],paths:{'/v1/security-scope':{get:{operationId:'securityScope',summary:'Analyze URL security scope and risk',parameters:[{name:'url',in:'query',required:true,schema:{type:'string',format:'uri'},example:'https://example.com'}],'x-payment-info':{price:{mode:'fixed',currency:'USD',amount:'0.01'},protocols:[{x402:{network:'eip155:8453',asset:ASSET,payTo:PAY_TO,scheme:'exact'}}]},responses:{'200':{description:'Analysis result',content:{'application/json':{schema:{type:'object'}}}},'402':{description:'Payment Required',headers:{'PAYMENT-REQUIRED':{description:'Base64 x402 v2 PaymentRequired',schema:{type:'string'}}},content:{'application/json':{schema:{type:'object'}}}}}}}}}};
const server=http.createServer(async(reqHttp,res)=>{
 const origin=`https://${reqHttp.headers.host}`;
 const u=new URL(reqHttp.url,origin);
 if(reqHttp.method==='OPTIONS'){cors(res);res.writeHead(204);return res.end();}
 if(u.pathname==='/health')return json(res,200,{ok:true});
 if(u.pathname==='/openapi.json')return json(res,200,openapi(origin));
 if(u.pathname==='/' )return json(res,200,{name:'URL Security Scope API',endpoint:'/v1/security-scope?url=https://example.com',price:'0.01 USDC',network:'eip155:8453',openapi:'/openapi.json'});
 if(u.pathname!=='/v1/security-scope'||reqHttp.method!=='GET')return json(res,404,{error:'not_found'});
 const target=u.searchParams.get('url');
 if(!target)return json(res,400,{error:'url query parameter required'});
 const resourceUrl=origin+u.pathname;
 const sig=reqHttp.headers['payment-signature'];
 if(!sig){const c=challenge(resourceUrl);return json(res,402,c,{'PAYMENT-REQUIRED':b64(c)});}
 let payload;try{payload=JSON.parse(Buffer.from(sig,'base64').toString());}catch{const c=challenge(resourceUrl);return json(res,402,{...c,error:'invalid payment signature encoding'},{'PAYMENT-REQUIRED':b64(c)});}
 try{
  const verify=await facilitator('/verify',payload);
  if(!verify.body.isValid){const c=challenge(resourceUrl);return json(res,402,{...c,error:verify.body.invalidReason||'payment verification failed'},{'PAYMENT-REQUIRED':b64(c)});}
  const settle=await facilitator('/settle',payload);
  if(!settle.body.success){const c=challenge(resourceUrl);return json(res,402,{...c,error:settle.body.errorReason||'payment settlement failed'},{'PAYMENT-REQUIRED':b64(c)});}
  const result=await analyze(target);
  return json(res,200,result,{'PAYMENT-RESPONSE':b64(settle.body)});
 }catch(e){return json(res,502,{error:'facilitator_unavailable'});}
});
server.listen(PORT,()=>console.log('listening',PORT));
