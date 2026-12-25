#!/bin/sh
# grafana_start.sh — connects Grafana to the other apps of a template before it starts.
#
# PROMETHEUS_URL, LOKI_URL and INFLUXDB_URL (with INFLUXDB_TOKEN) each become a data source.
# Only the files below are rewritten; data sources and dashboards made in the web page stay as they are.
# Grafana reads $INFLUXDB_TOKEN from its environment, so the token is not written to disk.
set -eu
PROV=/var/lib/grafana/phonecluster-provisioning
mkdir -p "$PROV/datasources" "$PROV/dashboards" "$PROV/plugins" "$PROV/alerting" "$PROV/home"
export GF_PATHS_PROVISIONING="$PROV"
DS="$PROV/datasources/phonecluster.yaml"

check() {
  case "$1" in
    http://*|https://*) ;;
    *) echo "Not a web address: $1" >&2; exit 2 ;;
  esac
  case "$1" in *[!A-Za-z0-9._:/@%?=\&~\[\]-]*) echo "Unsupported characters in $1" >&2; exit 2 ;; esac
}
source() { # name uid type url
  check "$4"
  printf '  - name: %s\n    uid: %s\n    type: %s\n    access: proxy\n    url: "%s"\n    editable: true\n' "$1" "$2" "$3" "$4"
}
{
  echo "apiVersion: 1"
  echo "datasources:"
  if [ -n "${PROMETHEUS_URL:-}" ]; then source Prometheus pc-prometheus prometheus "$PROMETHEUS_URL"; echo "    isDefault: true"; fi
  if [ -n "${LOKI_URL:-}" ]; then source Loki pc-loki loki "$LOKI_URL"; fi
  if [ -n "${INFLUXDB_URL:-}" ]; then
    source InfluxDB pc-influxdb influxdb "$INFLUXDB_URL"
    printf '    jsonData: {version: Flux, organization: phonecluster, defaultBucket: cluster}\n'
    printf '    secureJsonData: {token: "$INFLUXDB_TOKEN"}\n'
  fi
} > "$DS.tmp"
if [ -n "${PROMETHEUS_URL:-}${LOKI_URL:-}${INFLUXDB_URL:-}" ]; then mv -f "$DS.tmp" "$DS"; else rm -f "$DS.tmp" "$DS"; fi

if [ -n "${INFLUXDB_URL:-}" ]; then
  cat > "$PROV/dashboards/phonecluster.yaml" <<YAML
apiVersion: 1
providers:
  - {name: phonecluster, type: file, options: {path: "$PROV/home"}}
YAML
  cat > "$PROV/home/home-sensors.json" <<'JSON'
{"uid":"pc-home-sensors","title":"Home sensors","tags":["phonecluster"],"timezone":"browser","schemaVersion":39,"refresh":"1m","time":{"from":"now-24h","to":"now"},"panels":[{"id":1,"type":"timeseries","title":"Temperature","datasource":{"type":"influxdb","uid":"pc-influxdb"},"gridPos":{"h":8,"w":12,"x":0,"y":0},"fieldConfig":{"defaults":{"unit":"celsius","displayName":"${__field.labels.device}","custom":{"spanNulls":true}},"overrides":[]},"targets":[{"refId":"A","query":"from(bucket: \"cluster\") |> range(start: v.timeRangeStart, stop: v.timeRangeStop) |> filter(fn: (r) => r._measurement == \"sensors\" and r._field == \"temperature\") |> aggregateWindow(every: v.windowPeriod, fn: mean, createEmpty: false) |> keep(columns: [\"_time\", \"_value\", \"device\"])"}]},{"id":2,"type":"timeseries","title":"Humidity","datasource":{"type":"influxdb","uid":"pc-influxdb"},"gridPos":{"h":8,"w":12,"x":12,"y":0},"fieldConfig":{"defaults":{"unit":"percent","displayName":"${__field.labels.device}","custom":{"spanNulls":true}},"overrides":[]},"targets":[{"refId":"A","query":"from(bucket: \"cluster\") |> range(start: v.timeRangeStart, stop: v.timeRangeStop) |> filter(fn: (r) => r._measurement == \"sensors\" and r._field == \"humidity\") |> aggregateWindow(every: v.windowPeriod, fn: mean, createEmpty: false) |> keep(columns: [\"_time\", \"_value\", \"device\"])"}]},{"id":3,"type":"timeseries","title":"Power","datasource":{"type":"influxdb","uid":"pc-influxdb"},"gridPos":{"h":8,"w":12,"x":0,"y":8},"fieldConfig":{"defaults":{"unit":"watt","displayName":"${__field.labels.device}","custom":{"spanNulls":true}},"overrides":[]},"targets":[{"refId":"A","query":"from(bucket: \"cluster\") |> range(start: v.timeRangeStart, stop: v.timeRangeStop) |> filter(fn: (r) => r._measurement == \"sensors\" and r._field == \"power\") |> aggregateWindow(every: v.windowPeriod, fn: mean, createEmpty: false) |> keep(columns: [\"_time\", \"_value\", \"device\"])"}]},{"id":4,"type":"timeseries","title":"Battery level","datasource":{"type":"influxdb","uid":"pc-influxdb"},"gridPos":{"h":8,"w":12,"x":12,"y":8},"fieldConfig":{"defaults":{"unit":"percent","displayName":"${__field.labels.device}","custom":{"spanNulls":true}},"overrides":[]},"targets":[{"refId":"A","query":"from(bucket: \"cluster\") |> range(start: v.timeRangeStart, stop: v.timeRangeStop) |> filter(fn: (r) => r._measurement == \"sensors\" and r._field == \"battery\") |> aggregateWindow(every: v.windowPeriod, fn: mean, createEmpty: false) |> keep(columns: [\"_time\", \"_value\", \"device\"])"}]},{"id":5,"type":"timeseries","title":"Fine dust (PM2.5)","datasource":{"type":"influxdb","uid":"pc-influxdb"},"gridPos":{"h":8,"w":12,"x":0,"y":16},"fieldConfig":{"defaults":{"unit":"conµgm3","displayName":"${__field.labels.device}","custom":{"spanNulls":true}},"overrides":[]},"targets":[{"refId":"A","query":"from(bucket: \"cluster\") |> range(start: v.timeRangeStart, stop: v.timeRangeStop) |> filter(fn: (r) => r._measurement == \"sensors\" and r._field == \"pm2_5\") |> aggregateWindow(every: v.windowPeriod, fn: mean, createEmpty: false) |> keep(columns: [\"_time\", \"_value\", \"device\"])"}]}]}
JSON
  # Home Assistant stores each value under its unit, so this one draws a chart per unit
  cat > "$PROV/home/home-assistant.json" <<'JSON'
{"uid":"pc-home-assistant","title":"Home Assistant values","tags":["phonecluster"],"timezone":"browser","schemaVersion":39,"refresh":"1m","time":{"from":"now-24h","to":"now"},"templating":{"list":[{"name":"unit","label":"Unit","type":"query","datasource":{"type":"influxdb","uid":"pc-influxdb"},"query":{"query":"import \"influxdata/influxdb/schema\"\nschema.tagValues(bucket: \"cluster\", tag: \"_measurement\", predicate: (r) => exists r.entity_id and r._field == \"value\", start: -30d)"},"definition":"import \"influxdata/influxdb/schema\"\nschema.tagValues(bucket: \"cluster\", tag: \"_measurement\", predicate: (r) => exists r.entity_id and r._field == \"value\", start: -30d)","refresh":2,"includeAll":true,"multi":true,"current":{"text":["All"],"value":["$__all"]},"sort":1}]},"panels":[{"id":1,"type":"timeseries","title":"${unit}","datasource":{"type":"influxdb","uid":"pc-influxdb"},"repeat":"unit","repeatDirection":"h","maxPerRow":2,"gridPos":{"h":8,"w":12,"x":0,"y":0},"fieldConfig":{"defaults":{"displayName":"${__field.labels.entity_id}","custom":{"spanNulls":true}},"overrides":[]},"targets":[{"refId":"A","query":"from(bucket: \"cluster\") |> range(start: v.timeRangeStart, stop: v.timeRangeStop) |> filter(fn: (r) => r._measurement == \"${unit}\" and r._field == \"value\" and exists r.entity_id) |> aggregateWindow(every: v.windowPeriod, fn: mean, createEmpty: false) |> keep(columns: [\"_time\", \"_value\", \"entity_id\"])"}]}]}
JSON
else
  rm -f "$PROV/dashboards/phonecluster.yaml" "$PROV/home/home-sensors.json" "$PROV/home/home-assistant.json"
fi
exec /run.sh
