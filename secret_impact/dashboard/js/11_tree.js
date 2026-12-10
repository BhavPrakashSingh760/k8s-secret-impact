/* ---------- dependency tree ---------- */
function treeHtml(s){
  var g=s.graph,out={},inc={};
  g.edges.forEach(function(e){(out[e.from]=out[e.from]||[]).push(e);inc[e.to]=1;});
  var byId={};g.nodes.forEach(function(n){byId[n.id]=n;});
  var seen={};
  function nodeHtml(n,label,conf){
    var st=n.state?' <span class="small mut">['+esc(String(n.state).replace(/_/g,' '))+']</span>':'';
    return '<span class="tn '+esc(n.type)+'" title="'+esc(n.sub)+'"><b>'+esc(n.label)+'</b> <span class="small mut">'+esc(n.sub)+'</span>'+st+'</span>'+(label?' <span class="small mut">&mdash; '+esc(label)+'</span> ':'')+(conf?evChip(conf):'');
  }
  function rec(id,label,conf,depth){
    var n=byId[id];if(!n||depth>8)return '';
    var h='<li>'+nodeHtml(n,label,conf);
    if(seen[id]){return h+'</li>';}
    seen[id]=1;
    var ch=out[id]||[];
    if(ch.length){h+='<ul>';ch.forEach(function(e){h+=rec(e.to,e.label,e.confidence,depth+1);});h+='</ul>';}
    return h+'</li>';
  }
  var roots=g.nodes.filter(function(n){return !inc[n.id];}).map(function(n){return n.id;});
  if(!roots.length)roots=['secret'];
  var h='<ul class="tree">';roots.forEach(function(r){h+=rec(r,'','',0);});
  return h+'</ul><div class="small mut" style="margin:4px 0 10px">Flow: ExternalSecret &rarr; Kubernetes Secret &rarr; Deployment/StatefulSet/Job &rarr; Service/Application. Service and application links are inferred from selectors/labels.</div>';
}
var NC={store:'var(--n-store)',externalsecret:'var(--n-es)',certificate:'var(--n-es)',spc:'var(--n-es)',secret:'var(--n-secret)',workload:'var(--n-wl)',resource:'var(--n-res)',service:'var(--n-svc)',application:'var(--n-app)'};
function graphSvg(s){
  var g=s.graph,colOf={store:0,externalsecret:1,certificate:1,spc:1,secret:2,workload:3,resource:3,service:4,application:4};
  var used=uniq(g.nodes.map(function(n){return String(colOf[n.type]);})).sort(),cmap={};
  used.forEach(function(c,i){cmap[c]=i;});
  var cols={},pos={},W=210,H=46,GX=70,GY=14;
  g.nodes.forEach(function(n){var c=cmap[String(colOf[n.type])];(cols[c]=cols[c]||[]).push(n);});
  var maxn=1;for(var k in cols)maxn=Math.max(maxn,cols[k].length);
  var height=maxn*(H+GY)+GY,width=used.length*(W+GX)-GX+20;
  for(var c in cols){var n=cols[c].length,off=(height-(n*(H+GY)-GY))/2;cols[c].forEach(function(nd,i){pos[nd.id]={x:10+c*(W+GX),y:off+i*(H+GY)};});}
  var svg='<div class="graph"><svg xmlns="http://www.w3.org/2000/svg" width="'+width+'" height="'+height+'" viewBox="0 0 '+width+' '+height+'" role="img" aria-label="dependency graph"><defs><marker id="ar" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L8,4 L0,8 z" fill="var(--n-line)"/></marker></defs>';
  g.edges.forEach(function(e){var a=pos[e.from],b=pos[e.to];if(!a||!b)return;
    var x1=a.x+W,y1=a.y+H/2,x2=b.x,y2=b.y+H/2,mx=(x1+x2)/2;
    svg+='<path d="M'+x1+','+y1+' C'+mx+','+y1+' '+mx+','+y2+' '+x2+','+y2+'" class="ed" marker-end="url(#ar)"'+(e.confidence==='inferred'?' stroke-dasharray="5,3"':'')+'><title>'+esc(e.label+' ('+e.confidence+')')+'</title></path>';});
  g.nodes.forEach(function(n){var p=pos[n.id];var bad=n.state==='missing'||n.state==='Error'||n.state==='failed'||n.state==='False';
    svg+='<g><rect x="'+p.x+'" y="'+p.y+'" width="'+W+'" height="'+H+'" rx="6" class="nd'+(n.type==='secret'?' secret':'')+(bad?' bad':'')+'" style="fill:'+(NC[n.type]||'var(--n-wl)')+'"/>'
      +'<text x="'+(p.x+8)+'" y="'+(p.y+18)+'">'+esc(trunc(n.label,32))+'</text><text class="sub" x="'+(p.x+8)+'" y="'+(p.y+34)+'">'+esc(trunc(n.sub+(n.state?' ['+String(n.state).replace(/_/g,' ')+']':''),40))+'</text><title>'+esc(n.label+' | '+n.sub+(n.state?' | '+n.state:''))+'</title></g>';});
  svg+='</svg></div><div class="legend small mut" style="margin-top:4px"><span>Solid edge = confirmed</span><span>Dashed edge = inferred</span><span>Red border = missing / unhealthy</span><span>Blue box = this secret</span></div>';
  return svg;
}
function trunc(t,n){t=String(t);return t.length>n?t.substr(0,n-1)+'\u2026':t;}

