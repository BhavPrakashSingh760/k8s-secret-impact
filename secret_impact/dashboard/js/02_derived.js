/* ---------- derived fields ---------- */
S.forEach(function(s){
  var es=s.external_secret;
  s._es=es?(es.namespace?es.namespace+'/':'')+es.name:'';
  s._store=es?((es.store_kind||'')+'/'+(es.store_name||'')+(es.store&&es.store.provider?' ('+es.store.provider+')':'')):'';
  s._cons=s.consumers.map(function(c){return c.kind+'/'+c.name;});
  s._sync=es?s.sync_status:'N/A';
  s._hay=[s.cluster,s.namespace,s.name,s.type,s._es,s._store,s._cons.join(' '),s.consumers.map(function(c){return c.namespace+' '+c.methods.join(' ');}).join(' '),
    es?es.remote_refs.map(function(r){return (r.secretKey||'')+' '+r.key+' '+r.property;}).join(' '):'',s.managed_by||'',s.category||'',(s.data_key_names||[]).join(' ')].join(' ').toLowerCase();
});
var CLUSTERS=uniq(S.map(function(s){return s.cluster;}));
function uniq(a){var m={},o=[];a.forEach(function(x){if(x&&!m[x]){m[x]=1;o.push(x);}});return o.sort();}

