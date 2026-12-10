(function(){
'use strict';
var D=JSON.parse(document.getElementById('report-data').textContent);
var S=D.secrets, SUM=D.summary;
var RANK={Critical:4,High:3,Medium:2,Low:1,Unknown:0};
var RISKS=['Critical','High','Medium','Low','Unknown'];
function esc(s){return String(s==null?'':s).replace(/[&<>"']/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c];});}
function $(id){return document.getElementById(id);}
function cid(s){return s.cluster+'|'+s.namespace+'|'+s.name;}

