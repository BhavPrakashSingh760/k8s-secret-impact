/* ---------- filters ---------- */
function resetF(){F={q:'',cluster:'',ns:'',name:'',wtype:'',sync:'',risk:'',usage:'',consumers:'',type:''};}
function opt(v,sel,label){return '<option value="'+esc(v)+'"'+(v===sel?' selected':'')+'>'+esc(label==null?(v||'All'):label)+'</option>';}
function buildFilters(){
  var base=S.filter(function(s){return !F.cluster||s.cluster===F.cluster;});
  var nss=uniq(base.map(function(s){return s.namespace;}));
  var wt=uniq([].concat.apply([],S.map(function(s){return s.workload_types;})));
  var syncs=['Synced','Error','Unknown','Missing secret','N/A'];
  var h='';
  h+='<div><label>Global search</label><input id="f-q" type="search" placeholder="cluster, namespace, secret, workload, store, key..." value="'+esc(F.q)+'"></div>';
  h+='<div><label>Cluster</label><select id="f-cluster">'+opt('',F.cluster)+CLUSTERS.map(function(c){return opt(c,F.cluster);}).join('')+'</select></div>';
  h+='<div><label>Namespace</label><select id="f-ns">'+opt('',F.ns)+nss.map(function(c){return opt(c,F.ns);}).join('')+'</select></div>';
  h+='<div><label>Secret name contains</label><input id="f-name" type="search" value="'+esc(F.name)+'"></div>';
  h+='<div><label>Workload type</label><select id="f-wtype">'+opt('',F.wtype)+wt.map(function(c){return opt(c,F.wtype);}).join('')+'</select></div>';
  h+='<div><label>ExternalSecret status</label><select id="f-sync">'+opt('',F.sync)+opt('any-es',F.sync,'Has ExternalSecret')+opt('bad',F.sync,'Not Synced (problem)')+syncs.map(function(c){return opt(c,F.sync);}).join('')+'</select></div>';
  h+='<div><label>Risk level</label><select id="f-risk">'+opt('',F.risk)+RISKS.map(function(c){return opt(c,F.risk);}).join('')+'</select></div>';
  h+='<div><label>Usage</label><select id="f-usage">'+opt('',F.usage)+opt('Used',F.usage)+opt('Unused',F.usage)+opt('Unknown',F.usage)+'</select></div>';
  h+='<div><label>Secret type</label><select id="f-type">'+opt('',F.type)+uniq(S.filter(function(s){return s.exists;}).map(function(s){return s.type;})).map(function(c){return opt(c,F.type);}).join('')+'</select></div>';
  h+='<div><label>Consumers</label><select id="f-consumers">'+opt('',F.consumers)+BUCKETS.map(function(b){return opt(b,F.consumers);}).join('')+'</select></div>';
  $('filters').innerHTML=h;
}
$('filters').addEventListener('input',function(e){var m={'f-q':'q','f-name':'name'};if(m[e.target.id]){F[m[e.target.id]]=e.target.value;ST.page=1;render();}});
$('filters').addEventListener('change',function(e){
  var m={'f-cluster':'cluster','f-ns':'ns','f-wtype':'wtype','f-sync':'sync','f-risk':'risk','f-usage':'usage','f-type':'type','f-consumers':'consumers'};
  if(m[e.target.id]){F[m[e.target.id]]=e.target.value;if(e.target.id==='f-cluster')F.ns='';ST.page=1;if(e.target.id==='f-cluster')buildFilters();render();}
});
function filtered(){
  var q=F.q.trim().toLowerCase(),nm=F.name.trim().toLowerCase();
  var out=S.filter(function(s){
    if(F.cluster&&s.cluster!==F.cluster)return false;
    if(F.ns&&s.namespace!==F.ns)return false;
    if(nm&&s.name.toLowerCase().indexOf(nm)<0)return false;
    if(F.type&&s.type!==F.type)return false;
    if(F.consumers&&bucketOf(s.consumer_count)!==F.consumers)return false;
    if(F.wtype&&s.workload_types.indexOf(F.wtype)<0)return false;
    if(F.sync==='any-es'&&!s.external_secret)return false;
    else if(F.sync==='bad'&&!(s.external_secret&&s.sync_status!=='Synced'))return false;
    else if(F.sync&&F.sync!=='any-es'&&F.sync!=='bad'&&s._sync!==F.sync)return false;
    if(F.risk&&s.risk_level!==F.risk)return false;
    if(F.usage&&s.usage_status!==F.usage)return false;
    if(q){var parts=q.split(/\s+/);for(var i=0;i<parts.length;i++){if(s._hay.indexOf(parts[i])<0)return false;}}
    return true;
  });
  var col=COLS.filter(function(c){return c.k===ST.sort;})[0]||COLS[7];
  out.sort(function(a,b){var x=col.g(a),y=col.g(b);var r=(typeof x==='number'&&typeof y==='number')?x-y:String(x).localeCompare(String(y),undefined,{numeric:true});
    if(r===0&&col.k==='risk')r=a.consumer_count-b.consumer_count;
    if(r===0)r=cid(a).localeCompare(cid(b));return r*ST.dir;});
  return out;
}

