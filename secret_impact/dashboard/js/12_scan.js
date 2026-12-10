/* ---------- scan details tab ---------- */
function dgNs(m){return m.namespace||m.consumer_namespace||'';}
function yn(b){return b?'yes':'no';}
function clusterDetail(c){
  var h='<div class="panelbox"><div class="phd"><div><h2>'+esc(c.name)+' '+statusChip(c.status)+'</h2><p class="sub">Context <span class="mono">'+esc(c.context)+'</span>'+(c.server_version?' &middot; Kubernetes '+esc(c.server_version):'')+(c.transport?' &middot; transport '+esc(c.transport):'')+'</p></div></div>';
  if(c.status==='failed'||c.status==='interrupted')h+='<div class="warn bad">'+esc(c.error||c.status)+'</div>';
  var st=c.stats;
  if(st){
    var fl=topCounts(st.failures||{},10);
    h+=kv([['API calls',num(st.calls)],['Retries',num(st.retries)+(st.calls?' ('+pct(st.retries,st.calls,2)+')':'')],['Failures by class',esc(fl.length?fl.map(function(x){return x[0].replace(/_/g,' ')+' '+num(x[1]);}).join(', '):'none')],['Duration',secs(c.duration_s)]]);
  }
  var sk=Object.keys(c.types_skipped||{}).sort();
  if(sk.length){
    h+='<p class="small" style="margin:10px 0 4px"><b>Resource types skipped</b> ('+sk.length+'): not available in this cluster, so they contribute no data.</p><div class="small mono">'+sk.map(function(k){return esc(k)+' <span class="mut">('+esc(c.types_skipped[k])+')</span>';}).join('<br>')+'</div>';
  }
  if(c.errors.length){
    h+='<p class="small" style="margin:12px 0 4px"><b>Resources that could not be read</b> ('+c.errors.length+'); their consumers are missing from this report:</p><div class="tw" style="max-height:300px"><table><tr><th class="nosort">Resource</th><th class="nosort">Scope</th><th class="nosort">Error</th></tr>';
    c.errors.forEach(function(e){h+='<tr><td class="mono">'+esc(e.resource)+'</td><td>'+esc(e.scope)+'</td><td class="small">'+esc(e.error)+'</td></tr>';});
    h+='</table></div>';
  }
  return h+'</div>';
}
function renderScan(){
  var h='<div class="panelbox"><h2>Scan completeness</h2>'+kv([
    ['Scan ID',esc(D.scan_id)],['Started',date(D.scan_started)],['Finished',date(D.scan_finished)],['Tool',esc(D.tool+' '+D.tool_version)],
    ['Mode','Read-only (only <span class="mono">kubectl get</span>); secret values collected: <b>'+(D.secret_values_collected?'YES':'no')+'</b>'],
    ['Result',D.interrupted?'<b style="color:var(--bad)">Interrupted'+(D.interrupt_signal?' ('+esc(D.interrupt_signal)+')':'')+': partial report</b>':'Finished'],
    ['Clusters',SUM.clusters_scanned+' scanned ('+SUM.clusters_partial+' partial), '+SUM.clusters_failed+' failed of '+SUM.clusters_total]])+'</div>';
  if(D.problems&&D.problems.length)h+='<div class="warn">'+D.problems.map(esc).join('<br>')+'</div>';
  h+='<div class="panelbox"><div class="phd"><div><h2>Cluster comparison</h2><p class="sub">Sortable; export as CSV for audit evidence.</p></div></div>'+tbBox('clusters2')+'</div>';
  D.clusters.forEach(function(c){h+=clusterDetail(c);});
  if(D.diff){
    var d=D.diff;
    h+='<div class="panelbox"><h2>Changes since previous scan ('+esc(d.previous_scan)+')</h2>'+kv([['Added',esc(d.added.length)],['Removed',esc(d.removed.length)],['Changed',esc(d.changed.length)],['Risk increased',esc(d.risk_increased.join(', ')||'-')]]);
    if(d.changed.length)h+='<div style="margin-top:10px">'+tbBox('diff')+'</div>';
    h+='</div>';
  }
  var DG=D.missing_references||[];
  if(DG.length){
    h+='<div class="panelbox"><h2>Dangling references</h2><p class="sub">A consumer references a Secret that does not exist.</p>'
     +'<div class="filters noprint">'
     +'<div><label>Search</label><input id="dg-q" type="search" placeholder="secret, consumer, namespace..."></div>'
     +'<div><label>Cluster</label><select id="dg-cluster">'+opt('','','All')+uniq(DG.map(function(m){return m.cluster;})).map(function(v){return opt(v,'');}).join('')+'</select></div>'
     +'<div><label>Namespace</label><select id="dg-ns">'+opt('','','All')+uniq(DG.map(dgNs)).map(function(v){return opt(v,'');}).join('')+'</select></div>'
     +'<div><label>Consumer kind</label><select id="dg-kind">'+opt('','','All')+uniq(DG.map(function(m){return m.consumer_kind;})).map(function(v){return opt(v,'');}).join('')+'</select></div>'
     +'<div><label>Method</label><select id="dg-method">'+opt('','','All')+uniq(DG.map(function(m){return m.method;})).map(function(v){return opt(v,'');}).join('')+'</select></div>'
     +'<div><label>Active</label><select id="dg-active">'+opt('','','All')+opt('yes','','Active')+opt('no','','Not active')+'</select></div>'
     +'<div><label>Optional</label><select id="dg-opt">'+opt('','','All')+opt('yes','','Optional')+opt('no','','Required')+'</select></div>'
     +'</div>'+tbBox('dangling')+'</div>';
  }
  h+='<div class="panelbox"><h2>Risk classification rules</h2><p class="small mut">The highest level triggered wins. Every secret detail view lists the rules that fired and the evidence class (confirmed / inferred / unknown).</p><div class="tw" style="max-height:none"><table><tr><th class="nosort">Rule</th><th class="nosort">Level</th><th class="nosort">Condition</th></tr>';
  D.risk_rules.forEach(function(r){h+='<tr><td>'+esc(r.id)+'</td><td>'+(RANK[r.level]!=null?riskChip(r.level):esc(r.level))+'</td><td>'+esc(r.condition)+'</td></tr>';});
  h+='</table></div></div><div class="panelbox"><h2>Discovery strategy &amp; limitations</h2><ul class="small">'
   +'<li><b>Confirmed</b>: references read from workload specs (env, envFrom, volumes, projected, imagePullSecrets, ServiceAccount pull secrets, CSI nodePublishSecretRef, Ingress TLS/auth annotations, SecretStore credentials, embedded pod specs in custom resources).</li>'
   +'<li><b>Inferred</b>: custom-resource fields named like secret references, ConfigMap text mentioning a secret name, Service/application links from selectors and labels, CSI synced secrets.</li>'
   +'<li><b>Not visible</b>: secrets read through the Kubernetes API at runtime, use outside the cluster, CRDs not scanned or without read access, and what the application does on rotation.</li></ul></div>';
  $('tab-scan').innerHTML=h;
  tbReg('clusters2',TB.clusters.cols,function(){return D.clusters;},{sort:'Cluster',file:'cluster-comparison'});
  tbDraw('clusters2');
  if(D.diff&&D.diff.changed.length){
    tbReg('diff',[
      tbCol('Secret',function(c){return c.key;},function(c){return '<span class="mono">'+esc(c.key)+'</span>';}),
      tbCol('Risk change',function(c){var r=c.changes.risk_level;return r?r[0]+' -> '+r[1]:'';}),
      tbCol('Changes',function(c){return JSON.stringify(c.changes);},function(c){return '<span class="small">'+esc(JSON.stringify(c.changes))+'</span>';})
    ],function(){return D.diff.changed;},{size:25,file:'changes-since-previous-scan'});
    tbDraw('diff');
  }
  if(DG.length)initDangling(DG);
}

/* ---------- dangling references: search, filters, sorting, pagination, CSV ---------- */
function initDangling(DG){
  function rows(){
    var q=$('dg-q').value.trim().toLowerCase(),cl=$('dg-cluster').value,ns=$('dg-ns').value,kind=$('dg-kind').value,
        me=$('dg-method').value,ac=$('dg-active').value,op=$('dg-opt').value;
    return DG.filter(function(m){
      if(cl&&m.cluster!==cl)return false;
      if(ns&&dgNs(m)!==ns)return false;
      if(kind&&m.consumer_kind!==kind)return false;
      if(me&&m.method!==me)return false;
      if(ac&&yn(m.active)!==ac)return false;
      if(op&&yn(m.optional)!==op)return false;
      if(q&&[m.cluster,dgNs(m),m.name,m.consumer_kind,m.consumer_namespace,m.consumer_name,m.method].join(' ').toLowerCase().indexOf(q)<0)return false;
      return true;});
  }
  tbReg('dangling',[
    tbCol('Cluster',function(m){return m.cluster;}),
    tbCol('Missing secret',function(m){return dgNs(m)+'/'+m.name;}),
    tbCol('Consumer',function(m){return m.consumer_kind+'/'+m.consumer_namespace+'/'+m.consumer_name;}),
    tbCol('Method',function(m){return m.method;},function(m){return '<span class="small">'+esc(m.method)+'</span>';}),
    tbCol('Optional',function(m){return yn(m.optional);}),tbCol('Active',function(m){return yn(m.active);})
  ],rows,{size:25,file:'dangling-references',empty:'No dangling references match the filters.'});
  tbDraw('dangling');
  ['dg-q','dg-cluster','dg-ns','dg-kind','dg-method','dg-active','dg-opt'].forEach(function(id){
    $(id).addEventListener(id==='dg-q'?'input':'change',function(){TB.dangling.page=0;tbDraw('dangling');});});
}
