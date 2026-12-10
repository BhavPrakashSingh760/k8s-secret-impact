// Minimal DOM stub: executes the dashboard's inline script against an HTML document read from stdin and
// prints the innerHTML of every element the script rendered. Exit code 1 on any runtime error.
'use strict';
var fs = require('fs');
var html = fs.readFileSync(0, 'utf8');
var dataM = /<script id="report-data" type="application\/json">([\s\S]*?)<\/script>/.exec(html);
var scriptM = /<script id="dash-script">\n([\s\S]*?)\n<\/script>/.exec(html);
if (!dataM || !scriptM) { console.error('missing script blocks'); process.exit(1); }

var els = {};
function mk(id) {
  var attrs = {};
  var el = {
    id: id, innerHTML: '', textContent: '', className: '', style: {}, children: [], parentNode: null, offsetWidth: 800, scrollTop: 0,
    classList: { toggle: function () {}, add: function () {}, remove: function () {}, contains: function () { return false; } },
    setAttribute: function (k, v) { attrs[k] = String(v); }, getAttribute: function (k) { return k in attrs ? attrs[k] : null; },
    addEventListener: function () {}, removeEventListener: function () {}, appendChild: function (c) { return c; },
    querySelector: function () { return null; }, querySelectorAll: function () { return []; },
    closest: function () { return null; }, contains: function () { return false; }, click: function () {}
  };
  return el;
}
function byId(id) { if (!els[id]) els[id] = mk(id); return els[id]; }
els['report-data'] = mk('report-data'); els['report-data'].textContent = dataM[1];

var root = mk('html');
var store = {};
var doc = {
  getElementById: byId, documentElement: root, body: mk('body'),
  querySelectorAll: function () { return []; }, querySelector: function () { return null; },
  addEventListener: function () {}, createElement: function () { return mk('x'); }
};
var win = {
  innerWidth: 1400, innerHeight: 900, matchMedia: function () { return { matches: false }; },
  addEventListener: function () {}, scrollTo: function () {}, print: function () {}
};
var g = {
  document: doc, window: win, location: { hash: '', pathname: '/', search: '' },
  history: { replaceState: function () {} }, localStorage: { getItem: function (k) { return store[k] || null; }, setItem: function (k, v) { store[k] = v; } },
  Intl: Intl, Blob: function () {}, URL: { createObjectURL: function () { return ''; }, revokeObjectURL: function () {} },
  setTimeout: setTimeout, console: console, JSON: JSON, Date: Date, Math: Math
};
try {
  new Function('document', 'window', 'location', 'history', 'localStorage', 'Intl', 'Blob', 'URL', 'setTimeout', scriptM[1])
    (g.document, g.window, g.location, g.history, g.localStorage, g.Intl, g.Blob, g.URL, g.setTimeout);
} catch (e) {
  console.error('RUNTIME ERROR: ' + (e && e.stack || e));
  process.exit(1);
}
Object.keys(els).forEach(function (k) { if (els[k].innerHTML) console.log('<!--' + k + '-->\n' + els[k].innerHTML); });
console.log(els['meta'].textContent);
