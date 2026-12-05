#!/usr/bin/env python3
"""Dashboard v2: alerts, top IPs, charts and blocked IPs from SQLite."""
import os
import sqlite3

from flask import Flask, jsonify

DB = os.environ.get("PFA_DB", os.path.expanduser("~/pfa/alerts.db"))
app = Flask(__name__)

PAGE = """<!doctype html>
<html lang="fr"><head><meta charset="utf-8">
<title>PFA - Alertes</title>
<style>
body{font-family:Arial,sans-serif;margin:20px;background:#f4f6f8;color:#222}
.sub{color:#666;margin-bottom:16px}
table{border-collapse:collapse;width:100%;background:#fff;margin-bottom:24px}
th,td{border:1px solid #ddd;padding:6px 10px;text-align:left;font-size:14px}
th{background:#1f3a5f;color:#fff}
.sev1{background:#f8d7da}.sev2{background:#fff3cd}
.charts{display:flex;gap:16px;flex-wrap:wrap;margin-bottom:24px}
.box{flex:1;min-width:320px;background:#fff;border:1px solid #ddd;padding:10px}
.box div{position:relative;height:260px}
</style></head><body>
<h1>Alertes Suricata</h1>
<div class="sub">Total : <span id="total">0</span> | mise a jour : <span id="upd">-</span></div>
<div class="charts">
<div class="box"><div><canvas id="c1"></canvas></div></div>
<div class="box"><div><canvas id="c2"></canvas></div></div>
</div>
<h2>Dernieres alertes</h2>
<table id="alerts"><thead><tr><th>Heure</th><th>Source</th><th>Destination</th><th>Signature</th><th>Severite</th></tr></thead><tbody></tbody></table>
<h2>Top 10 des adresses sources</h2>
<table id="top"><thead><tr><th>Adresse IP</th><th>Alertes</th></tr></thead><tbody></tbody></table>
<h2>Adresses bloquees</h2>
<table id="blocked"><thead><tr><th>Adresse IP</th><th>Bloquee a</th><th>Raison</th><th>Fin prevue</th><th>Statut</th></tr></thead><tbody></tbody></table>
<script src="/static/chart.umd.min.js"></script>
<script>
function fill(id, rows, cols, cls){
  var tb=document.querySelector("#"+id+" tbody"); tb.innerHTML="";
  rows.forEach(function(r){
    var tr=document.createElement("tr");
    if(cls){tr.className=cls(r);}
    cols(r).forEach(function(t){
      var td=document.createElement("td"); td.textContent=t; tr.appendChild(td);
    });
    tb.appendChild(tr);
  });
}
function addr(ip,port){return port===null?ip:ip+":"+port;}
var c1=new Chart(document.getElementById("c1"),{type:"line",
  data:{labels:[],datasets:[{label:"Alertes par minute",data:[],borderColor:"#1f3a5f",tension:0.2}]},
  options:{animation:false,maintainAspectRatio:false,scales:{y:{beginAtZero:true,ticks:{precision:0}}}}});
var c2=new Chart(document.getElementById("c2"),{type:"bar",
  data:{labels:[],datasets:[{label:"Alertes par signature",data:[],backgroundColor:"#1f3a5f"}]},
  options:{animation:false,maintainAspectRatio:false,indexAxis:"y",scales:{x:{beginAtZero:true,ticks:{precision:0}}}}});
function refresh(){
  fetch("/api/data").then(function(r){return r.json();}).then(function(d){
    document.getElementById("total").textContent=d.total;
    document.getElementById("upd").textContent=new Date().toLocaleTimeString();
    fill("alerts", d.alerts, function(a){
      return [a.timestamp, addr(a.src_ip,a.src_port), addr(a.dest_ip,a.dest_port), a.signature, a.severity];
    }, function(a){return "sev"+a.severity;});
    fill("top", d.top, function(t){return [t.src_ip, t.n];});
    fill("blocked", d.blocked, function(b){
      return [b.ip, b.blocked_at, b.reason||"", b.unblock_at||"", b.unblocked_at?"debloquee":"bloquee"];
    });
    c1.data.labels=d.per_minute.map(function(r){return r.minute.slice(11);});
    c1.data.datasets[0].data=d.per_minute.map(function(r){return r.n;});
    c1.update();
    c2.data.labels=d.by_signature.map(function(r){return r.signature;});
    c2.data.datasets[0].data=d.by_signature.map(function(r){return r.n;});
    c2.update();
  }).catch(function(){document.getElementById("upd").textContent="erreur";});
}
refresh(); setInterval(refresh, 3000);
</script></body></html>"""


def query(sql):
    conn = sqlite3.connect("file:" + DB + "?mode=ro", uri=True, timeout=5)
    conn.row_factory = sqlite3.Row
    try:
        return [dict(r) for r in conn.execute(sql)]
    finally:
        conn.close()


@app.route("/")
def index():
    return PAGE


@app.route("/api/data")
def data():
    alerts = query(
        "SELECT timestamp, src_ip, src_port, dest_ip, dest_port, signature,"
        " severity FROM alerts ORDER BY id DESC LIMIT 20"
    )
    top = query(
        "SELECT src_ip, COUNT(*) AS n FROM alerts"
        " GROUP BY src_ip ORDER BY n DESC LIMIT 10"
    )
    total = query("SELECT COUNT(*) AS n FROM alerts")[0]["n"]
    per_minute = query(
        "SELECT substr(timestamp,1,16) AS minute, COUNT(*) AS n FROM alerts"
        " GROUP BY minute ORDER BY minute DESC LIMIT 60"
    )
    per_minute.reverse()
    by_signature = query(
        "SELECT signature, COUNT(*) AS n FROM alerts"
        " GROUP BY signature ORDER BY n DESC LIMIT 8"
    )
    blocked = query("SELECT * FROM blocked_ips ORDER BY blocked_at DESC LIMIT 10")
    return jsonify(alerts=alerts, top=top, total=total, per_minute=per_minute,
                   by_signature=by_signature, blocked=blocked)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
