#!/bin/bash
#
# Tests select_hosted_zone of deploy-ansible.sh on sample answers of `aws route53 list-hosted-zones`.
# Needs bash and jq, no AWS:   ./scripts/hosted-zone-test.sh
set -uo pipefail

source <(sed -n '/^select_hosted_zone() {$/,/^}$/p' "$(dirname "${BASH_SOURCE[0]}")/deploy-ansible.sh")

zones() {
  local list=""
  for zone in "$@"; do
    IFS=: read -r id private name <<< "${zone}"
    list+="${list:+,}{\"Id\":\"/hostedzone/${id}\",\"Name\":\"${name}\",\"Config\":{\"PrivateZone\":${private}}}"
  done
  echo "{\"HostedZones\":[${list}]}"
}

failures=0

expect() {
  local title="$1" expected="$2" actual
  shift 2
  actual=$(select_hosted_zone "$@" 2>&1) || actual="FAILS: ${actual}"
  if [[ "${actual}" == ${expected} ]]; then
    echo "ok    ${title}"
  else
    echo "FAIL  ${title}: expected '${expected}', got '${actual}'"
    failures=$((failures + 1))
  fi
}

DEV=$(zones ALLORA:false:allora-it.org. PANDA:false:dev01.sportpanda.at. DEV:false:dev01.alpha-prosoft.com.)
PROD=$(zones CLUB:false:imherelab.club. PANDA:false:sportpanda.at. QUEEN:false:langos-queen.at. \
             PROD:false:prod01.alpha-prosoft.com. INNER:true:prod01.alpha-prosoft.internal.)
CHILD_FIRST=$(zones CHILD:false:mailtest2.dev01.alpha-prosoft.com. PANDA:false:dev01.sportpanda.at. DEV:false:dev01.alpha-prosoft.com.)
CHILD_LAST=$(zones DEV:false:dev01.alpha-prosoft.com. CHILD:false:mailtest.dev01.alpha-prosoft.com.)
TWO_ENVIRONMENTS=$(zones DEV:false:dev01.alpha-prosoft.com. TEST:false:test01.alpha-prosoft.com.)
UNRELATED=$(zones ONE:false:one-alpha-prosoft.com. TWO:false:alpha-prosoft.org.)
LOOKALIKE=$(zones DEV:false:dev01.alpha-prosoft.com. OTHER:false:notdev01.alpha-prosoft.com.)

expect "one zone" "/hostedzone/DEV dev01.alpha-prosoft.com." "$(zones DEV:false:dev01.alpha-prosoft.com.)" false alpha-prosoft dev01
expect "dev01 as it is: alias zones do not match" "/hostedzone/DEV dev01.alpha-prosoft.com." "${DEV}" false alpha-prosoft dev01
expect "prod01 as it is: alias zones do not match" "/hostedzone/PROD prod01.alpha-prosoft.com." "${PROD}" false alpha-prosoft prod01
expect "the private zone is chosen apart from the public one" "/hostedzone/INNER prod01.alpha-prosoft.internal." "${PROD}" true alpha-prosoft prod01
expect "no private zone: nothing" "" "${DEV}" true alpha-prosoft dev01
expect "a child zone listed first is never chosen" "/hostedzone/DEV dev01.alpha-prosoft.com." "${CHILD_FIRST}" false alpha-prosoft dev01
expect "a child zone listed last is never chosen" "/hostedzone/DEV dev01.alpha-prosoft.com." "${CHILD_LAST}" false alpha-prosoft dev01
expect "of two environments' zones the one named like the environment" "/hostedzone/TEST test01.alpha-prosoft.com." "${TWO_ENVIRONMENTS}" false alpha-prosoft test01
expect "a name that only ends like the parent is no child" "/hostedzone/DEV dev01.alpha-prosoft.com." "${LOOKALIKE}" false alpha-prosoft dev01
expect "two unrelated matches fail and are named" "FAILS: *one-alpha-prosoft.com., alpha-prosoft.org.*" "${UNRELATED}" false alpha-prosoft dev01
expect "the configured filter decides" "/hostedzone/PANDA dev01.sportpanda.at." "${DEV}" false sportpanda dev01

exit "${failures}"
