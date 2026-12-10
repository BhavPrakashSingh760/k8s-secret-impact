/* ---------- state ---------- */
var F={q:'',cluster:'',ns:'',name:'',wtype:'',sync:'',risk:'',usage:'',consumers:'',type:''};
var ST={sort:'risk',dir:-1,page:1,size:50,open:{}};
var COLS=[
 {k:'cluster',t:'Cluster',g:function(s){return s.cluster;}},
 {k:'namespace',t:'Namespace',g:function(s){return s.namespace;}},
 {k:'name',t:'Secret Name',g:function(s){return s.name;}},
 {k:'es',t:'ExternalSecret',g:function(s){return s._es;}},
 {k:'store',t:'Secret Store',g:function(s){return s._store;}},
 {k:'count',t:'Consumers',g:function(s){return s.consumer_count;}},
 {k:'details',t:'Consumer Details',g:function(s){return s._cons.join(',');},ns:1},
 {k:'risk',t:'Risk Level',g:function(s){return RANK[s.risk_level];}},
 {k:'sync',t:'Sync Status',g:function(s){return s._sync;}},
 {k:'updated',t:'Last Updated',g:function(s){return s.last_updated||'';}},
 {k:'usage',t:'Usage Status',g:function(s){return s.usage_status;}}
];

