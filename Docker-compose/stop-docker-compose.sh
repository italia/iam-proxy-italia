#!/bin/bash
# Same defaults as run-docker-compose.sh when unset or empty
DEFAULT_SATOSA_HOSTNAME="iam-proxy-italia.example.org"
DEFAULT_TRUST_ANCHOR_HOSTNAME="trust-anchor.example.org"
DEFAULT_OPENID_CIE_PROVIDER_HOSTNAME="cie-provider.example.org"
export SATOSA_HOSTNAME="${SATOSA_HOSTNAME:-$DEFAULT_SATOSA_HOSTNAME}"
export TRUST_ANCHOR_HOSTNAME="${TRUST_ANCHOR_HOSTNAME:-$DEFAULT_TRUST_ANCHOR_HOSTNAME}"
export OPENID_CIE_PROVIDER_HOSTNAME="${OPENID_CIE_PROVIDER_HOSTNAME:-$DEFAULT_OPENID_CIE_PROVIDER_HOSTNAME}"
DEFAULT_DEMO_WALLET_INSTANCE_HOSTNAME="demo-wi.example.org"
export DEMO_WALLET_INSTANCE_HOSTNAME="${DEMO_WALLET_INSTANCE_HOSTNAME:-$DEFAULT_DEMO_WALLET_INSTANCE_HOSTNAME}"
# Hostnames of the PagoPA conformance tool, added to /etc/hosts by run-docker-compose.sh
WCT_HOSTNAMES=("trust-anchor.wct.example.org" "wallet-provider.wct.example.org" "credential-issuer.wct.example.org")

function help {
  echo ""
  echo "### stop-docker-compose.sh"
  echo ""
  echo "Down iamthe -proxy-italia docker compose"
  echo ""
  echo "#### Options"
  echo "-a remove all builded after down, like -i, -d"
  echo "-d remove django_sp image after down"
  echo "-i remove iam-proxy-italia image after down"
  echo "-h print this help"
  echo ""
  echo "If present, SATOSA_HOSTNAME (${SATOSA_HOSTNAME}), demo hostnames (${OPENID_CIE_PROVIDER_HOSTNAME}, ${TRUST_ANCHOR_HOSTNAME}, ${DEMO_WALLET_INSTANCE_HOSTNAME}, ${WCT_HOSTNAMES[*]}) are removed from /etc/hosts (see run-docker-compose.sh -h)."
  echo "The iam-proxy-italia Docker network is retained (external) to avoid host network interface teardown that can disconnect the machine from the internet."
  echo ""
}

# $2 is the image name without registry and tag. The full reference comes from docker-compose.yml.
function remove_image () {
  if [ "$1" == "true" ]; then
    local image
    image=$(docker compose -f docker-compose.yml --profile "*" config --images | grep -E "(^|/)$2:" | sort -u)
    echo -e "Remove ${image} docker image"
    docker image rm "${image}"
  fi
}

while getopts ":adhi" opt; do
  case ${opt} in
    a)
      DJANGO_SP="true"
      IAM_PROXY_ITALIA="true"
      ;;
    d)
      DJANGO_SP="true"
      ;;
    h)
      help
      exit 0
      ;;
    i)
      IAM_PROXY_ITALIA="true"
      ;;
    ?)
      echo "Invalid option: -${OPTARG}."
      echo ""
      help
      exit 1
      ;;
  esac
done


echo -e "\n"
echo -e "Eseguo il down della composizione. \n"
docker compose -f docker-compose.yml --profile "*" down -v --remove-orphans
remove_image "$DJANGO_SP" "iam-proxy-italia-djangosaml2_sp"
remove_image "$IAM_PROXY_ITALIA" "iam-proxy-italia"

for _h in "${SATOSA_HOSTNAME}" "${OPENID_CIE_PROVIDER_HOSTNAME}" "${TRUST_ANCHOR_HOSTNAME}" "${DEMO_WALLET_INSTANCE_HOSTNAME}" "${WCT_HOSTNAMES[@]}"; do
  if grep -q "${_h}" /etc/hosts 2>/dev/null; then
    tmp=$(mktemp)
    grep -v "${_h}" /etc/hosts > "$tmp"
    if sudo cp "$tmp" /etc/hosts 2>/dev/null; then
      echo "Removed ${_h} from /etc/hosts."
    fi
    rm -f "$tmp"
  fi
done

exit 0
