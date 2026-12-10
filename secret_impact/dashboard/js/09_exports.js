/* ---------- exports ---------- */
function download(name,text,mime){var b=new Blob([text],{type:mime});var a=document.createElement('a');a.href=URL.createObjectURL(b);a.download=name;document.body.appendChild(a);a.click();setTimeout(function(){URL.revokeObjectURL(a.href);a.parentNode.removeChild(a);},500);}
function csvSafe(v){v=String(v==null?'':v);if(/^[=+\-@\t\r]/.test(v))v="'"+v;return '"'+v.replace(/"/g,'""')+'"';}
$('b-csv').onclick=function(){
  var head=['cluster','namespace','secret_name','secret_type','externalsecret','secret_store','provider','remote_keys','consumers','workloads','consumer_details','consumption_methods','risk_level','sync_status','last_updated','usage_status','recommended_action'];
  var lines=[head.join(',')];
  filtered().forEach(function(s){var es=s.external_secret||{},st=es.store||{};
    var keys=(es.remote_refs||[]).map(function(r){return r.key+(r.property?'#'+r.property:'');}).filter(Boolean).join('; ');
    var meth={};s.consumers.forEach(function(c){c.methods.forEach(function(m){meth[m]=1;});});
    lines.push([s.cluster,s.namespace,s.name,s.type,s._es,es.store_name||'',st.provider||'',keys,s.consumer_count,s.workload_count,s.consumers.map(function(c){return c.kind+'/'+c.namespace+'/'+c.name;}).join('; '),Object.keys(meth).join('; '),s.risk_level,s._sync,s.last_updated,s.usage_status,s.recommended_action].map(csvSafe).join(','));});
  download('secret-dependency-filtered.csv',lines.join('\r\n')+'\r\n','text/csv');
};
$('b-json').onclick=function(){
  var out=filtered().map(function(s){var o={};for(var k in s){if(k.charAt(0)!=='_')o[k]=s[k];}return o;});
  download('secret-dependency-filtered.json',JSON.stringify({scan_id:D.scan_id,scan_started:D.scan_started,filters:F,count:out.length,secrets:out},null,2),'application/json');
};
$('b-dl').onclick=function(){download('secret-dependency-report.html','<!DOCTYPE html>\n'+document.documentElement.outerHTML,'text/html');};
$('b-print').onclick=function(){
  var o=ST.size,op=ST.page,saved={};
  ST.size=100000;ST.page=1;render();
  Object.keys(TB).forEach(function(k){saved[k]=[TB[k].size,TB[k].page];TB[k].size=0;TB[k].page=0;if($('tb-'+k))tbDraw(k);});
  window.print();
  ST.size=o;ST.page=op;render();
  Object.keys(saved).forEach(function(k){TB[k].size=saved[k][0];TB[k].page=saved[k][1];if($('tb-'+k))tbDraw(k);});
};

