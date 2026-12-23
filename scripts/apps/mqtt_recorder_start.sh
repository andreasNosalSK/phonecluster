#!/bin/sh
# mqtt_recorder_start.sh — Telegraf between Mosquitto and InfluxDB, configured from the environment.
# Telegraf fills in ${...} itself, so no login is written to the file.
set -eu
CONF=/tmp/telegraf.conf
case "${MQTT_HOST:-}" in ""|*"{{"*) echo "MQTT_HOST is not set: the address of your mosquitto app" >&2; exit 2;; esac
case "${INFLUXDB_URL:-}" in ""|*"{{"*) echo "INFLUXDB_URL is not set: for example http://192.168.1.20:8075" >&2; exit 2;; esac
cat > "$CONF" <<'TOML'
[agent]
  interval = "10s"
  flush_interval = "10s"
  omit_hostname = true

[[outputs.influxdb_v2]]
  urls = ["${INFLUXDB_URL}"]
  token = "${INFLUXDB_TOKEN}"
  organization = "${INFLUXDB_ORG}"
  bucket = "${INFLUXDB_BUCKET}"

# Zigbee2MQTT: zigbee2mqtt/<device> {"temperature": 21.4, "humidity": 40, ...}
[[inputs.mqtt_consumer]]
  servers = ["tcp://${MQTT_HOST}:${MQTT_PORT}"]
  username = "${MQTT_USERNAME}"
  password = "${MQTT_PASSWORD}"
  topics = ["zigbee2mqtt/+"]
  topic_tag = ""
  startup_error_behavior = "retry"
  name_override = "sensors"
  data_format = "json"
  fieldexclude = ["update_*", "last_seen*"]
  [[inputs.mqtt_consumer.topic_parsing]]
    topic = "zigbee2mqtt/+"
    tags = "source/device"

# PhoneCluster's own SDS011 dust sensor bridge: printfarm/air/<zone> {"pm2_5": 4.1, "pm10_0": 7.9}
[[inputs.mqtt_consumer]]
  servers = ["tcp://${MQTT_HOST}:${MQTT_PORT}"]
  username = "${MQTT_USERNAME}"
  password = "${MQTT_PASSWORD}"
  topics = ["printfarm/air/+"]
  topic_tag = ""
  startup_error_behavior = "retry"
  name_override = "sensors"
  data_format = "json"
  fieldexclude = ["ts"]
  [[inputs.mqtt_consumer.topic_parsing]]
    topic = "printfarm/air/+"
    tags = "_/_/device"

# Tasmota: tele/<device>/SENSOR {"DS18B20": {"Temperature": 21.4}}
[[inputs.mqtt_consumer]]
  servers = ["tcp://${MQTT_HOST}:${MQTT_PORT}"]
  username = "${MQTT_USERNAME}"
  password = "${MQTT_PASSWORD}"
  topics = ["tele/+/SENSOR"]
  topic_tag = ""
  startup_error_behavior = "retry"
  name_override = "tasmota"
  data_format = "json"
  [[inputs.mqtt_consumer.topic_parsing]]
    topic = "tele/+/SENSOR"
    tags = "_/device/_"

# ESPHome: <device>/sensor/<name>/state 21.4
[[inputs.mqtt_consumer]]
  servers = ["tcp://${MQTT_HOST}:${MQTT_PORT}"]
  username = "${MQTT_USERNAME}"
  password = "${MQTT_PASSWORD}"
  topics = ["+/sensor/+/state"]
  topic_tag = ""
  startup_error_behavior = "retry"
  name_override = "esphome"
  data_format = "value"
  data_type = "float"
  [[inputs.mqtt_consumer.topic_parsing]]
    topic = "+/sensor/+/state"
    tags = "device/_/sensor/_"
TOML
exec telegraf --config "$CONF"
