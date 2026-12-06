#!/bin/sh
# Runs inside the disposable router; exercise a meowz-only login, not root ACLs.
set -eu
uci set rpcd.meowz_review=login
uci set rpcd.meowz_review.username=meowz-review
uci set 'rpcd.meowz_review.password=$p$root'
uci add_list rpcd.meowz_review.read=luci-app-meowz
uci add_list rpcd.meowz_review.write=luci-app-meowz
uci commit rpcd
/etc/init.d/rpcd restart
sleep 1
sid=$(ubus call session login '{"username":"meowz-review","password":""}' | jsonfilter -e '@.ubus_rpc_session')
[ -n "$sid" ]
# uhttpd enforces the ubus transport ACL; rpcd additionally checks file paths.
rpc() {
    curl --noproxy '*' -fsS -H 'Content-Type: application/json' --data \
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"call\",\"params\":[\"$sid\",\"file\",\"$1\",$2]}" http://127.0.0.1/ubus
}
result=$(rpc exec '{"command":"/usr/libexec/meowz-api","params":["GET","/version"]}')
[ "$(jsonfilter -s "$result" -e '@.result[0]')" = 0 ]
[ "$(jsonfilter -s "$result" -e '@.result[1].code')" = 0 ]
result=$(rpc exec '{"command":"/bin/sh","params":["-c","true"]}')
[ "$(jsonfilter -s "$result" -e '@.result[0]')" != 0 ]
# file.write is intentionally unavailable: CGI upload cannot chmod a YAML
# payload executable. The exact config path is the only persistent write grant.
result=$(rpc write '{"path":"/etc/meowz/config.yaml","data":"bad","mode":493}')
[ "$(jsonfilter -s "$result" -e '@.result[0]')" != 0 ]
curl --noproxy '*' -fsS --data-urlencode "sessionid=$sid" --data-urlencode 'path=/etc/meowz/config.yaml' \
    http://127.0.0.1/cgi-bin/cgi-download > /tmp/meowz-delegated-download
cmp /tmp/meowz-delegated-download /etc/meowz/config.yaml
printf "rules: ['MATCH,DIRECT']\n" > /tmp/meowz-upload-source
curl --noproxy '*' -fsS -F "sessionid=$sid" -F filename=/tmp/meowz-luci-check.yaml \
    -F filedata=@/tmp/meowz-upload-source http://127.0.0.1/cgi-bin/cgi-upload > /tmp/meowz-upload-result
cmp /tmp/meowz-upload-source /tmp/meowz-luci-check.yaml
result=$(rpc exec '{"command":"/usr/libexec/meowz-validate","params":["check"]}')
[ "$(jsonfilter -s "$result" -e '@.result[1].code')" = 0 ]
result=$(rpc exec '{"command":"/usr/libexec/meowz-validate","params":["check","-v"]}')
[ "$(jsonfilter -s "$result" -e '@.result[1].code')" != 0 ]
result=$(rpc exec '{"command":"/usr/libexec/meowz-validate","params":["check -v"]}')
[ "$(jsonfilter -s "$result" -e '@.result[1].code')" != 0 ]
result=$(rpc remove '{"path":"/tmp/meowz-luci-check.yaml"}')
[ "$(jsonfilter -s "$result" -e '@.result[0]')" = 0 ]
uci delete rpcd.meowz_review
uci commit rpcd
rm -f /tmp/meowz-delegated-download /tmp/meowz-upload-source /tmp/meowz-upload-result
printf 'DELEGATED_OK\n'
