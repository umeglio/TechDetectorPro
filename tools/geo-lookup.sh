#!/usr/bin/env bash
# =============================================================================
# geo-lookup.sh - posizione e hosting di un server: paese, citta', ASN,
# provider (Aruba, AWS, Azure, Google Cloud, OVH, Hetzner, Cloudflare...),
# tipo (cloud pubblico, hosting, CDN, operatore) e region cloud AWS/Google.
#
# Autore: Umberto Meglio - Supporto alla creazione: Claude di Anthropic
#
# Uso:  ./geo-lookup.sh www.esempio.it 81.88.58.193 ...   (report leggibile)
#       ./geo-lookup.sh --csv -f elenco.txt                (una riga per voce)
#       ./geo-lookup.sh --self                             (IP pubblico di questa macchina)
# Puo' essere anche incluso da altri script:  . geo-lookup.sh  -> funzione geo_lookup
#
# Privacy: l'unico dato inviato e' l'IP da localizzare, a ipwho.is. Gli elenchi
# IP ufficiali di AWS e Google Cloud si scaricano al massimo una volta a settimana
# in ~/.cache/techdetector e il confronto avviene in locale.
# Requisiti: bash, curl, awk (jq facoltativo).
# =============================================================================

GEO_API="https://ipwho.is/"
GEO_CACHE="${XDG_CACHE_HOME:-$HOME/.cache}/techdetector"
AWS_URL="https://ip-ranges.amazonaws.com/ip-ranges.json"
GCP_URL="https://www.gstatic.com/ipranges/cloud.json"

# ASN -> "provider|tipo"
geo_asn_provider() {
  case "$1" in
    16509|14618|8987) echo "Amazon Web Services|cloud" ;;
    8075|8068|8069|12076) echo "Microsoft Azure|cloud" ;;
    396982|19527) echo "Google Cloud|cloud" ;;
    15169) echo "Google|google" ;;
    31034) echo "Aruba|hosting" ;;          39729) echo "Register.it|hosting" ;;
    12637) echo "Seeweb|hosting" ;;         8560) echo "IONOS|hosting" ;;
    47583) echo "Hostinger|hosting" ;;      16276) echo "OVHcloud|cloud" ;;
    24940) echo "Hetzner|cloud" ;;          213230) echo "Hetzner Cloud|cloud" ;;
    14061) echo "DigitalOcean|cloud" ;;     63949) echo "Akamai Cloud (Linode)|cloud" ;;
    20473) echo "Vultr|cloud" ;;            12876) echo "Scaleway|cloud" ;;
    51167) echo "Contabo|cloud" ;;          31898) echo "Oracle Cloud|cloud" ;;
    36351) echo "IBM Cloud|cloud" ;;        45102|37963) echo "Alibaba Cloud|cloud" ;;
    132203) echo "Tencent Cloud|cloud" ;;
    13335|209242) echo "Cloudflare|cdn" ;;  20940|16625|32787) echo "Akamai|cdn" ;;
    54113) echo "Fastly|cdn" ;;             60068) echo "CDN77|cdn" ;;
    3269) echo "TIM|isp" ;;                 12874) echo "Fastweb|isp" ;;
    30722) echo "Vodafone Italia|isp" ;;    1267) echo "WINDTRE|isp" ;;
    *) echo "" ;;
  esac
}
# se l'ASN non e' noto si prova con il nome dell'organizzazione
geo_org_provider() {
  local o; o=$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')
  case "$o" in
    *amazon*|*aws*) echo "Amazon Web Services|cloud" ;;  *microsoft*|*azure*) echo "Microsoft Azure|cloud" ;;
    *google*) echo "Google Cloud|cloud" ;;               *aruba*) echo "Aruba|hosting" ;;
    *register.it*) echo "Register.it|hosting" ;;         *ovh*) echo "OVHcloud|cloud" ;;
    *hetzner*) echo "Hetzner|cloud" ;;                   *digitalocean*) echo "DigitalOcean|cloud" ;;
    *oracle*) echo "Oracle Cloud|cloud" ;;               *alibaba*|*aliyun*) echo "Alibaba Cloud|cloud" ;;
    *cloudflare*) echo "Cloudflare|cdn" ;;               *akamai*) echo "Akamai|cdn" ;;
    *fastly*) echo "Fastly|cdn" ;;                       *ionos*) echo "IONOS|hosting" ;;
    *seeweb*) echo "Seeweb|hosting" ;;                   *) echo "" ;;
  esac
}
geo_region_name() {
  case "$1" in
    us-east-1|us-east4) echo "N. Virginia" ;; us-east-2) echo "Ohio" ;; us-west-1) echo "N. California" ;;
    us-west-2|us-west1) echo "Oregon" ;; eu-west-1) echo "Ireland" ;; eu-west-2|europe-west2) echo "London" ;;
    eu-west-3|europe-west9) echo "Paris" ;; eu-central-1|europe-west3) echo "Frankfurt" ;;
    eu-central-2|europe-west6) echo "Zurich" ;; eu-south-1|europe-west8) echo "Milan" ;; europe-west12) echo "Turin" ;;
    eu-south-2|europe-southwest1) echo "Spain" ;; eu-north-1) echo "Stockholm" ;; europe-west1) echo "Belgium" ;;
    europe-west4) echo "Netherlands" ;; europe-north1) echo "Finland" ;; europe-central2) echo "Warsaw" ;;
    us-central1) echo "Iowa" ;; us-east1) echo "South Carolina" ;; ap-south-1|asia-south1) echo "Mumbai" ;;
    ap-southeast-1|asia-southeast1) echo "Singapore" ;; ap-northeast-1|asia-northeast1) echo "Tokyo" ;;
    ap-southeast-2|australia-southeast1) echo "Sydney" ;; sa-east-1) echo "São Paulo" ;; ca-central-1) echo "Canada" ;;
    *) echo "" ;;
  esac
}

geo_is_private() {
  case "$1" in
    10.*|192.168.*|127.*|169.254.*|0.*|::1|fc*|fd*|fe80*) return 0 ;;
    172.1[6-9].*|172.2[0-9].*|172.3[01].*) return 0 ;;
    100.6[4-9].*|100.[7-9][0-9].*|100.1[01][0-9].*|100.12[0-7].*) return 0 ;;
  esac
  return 1
}

# nome host -> primo indirizzo IPv4 (o IPv6) ; un IP viene restituito tale e quale
geo_resolve() {
  local h=$1 ip=""
  h=${h#*://}; h=${h%%/*}; h=${h%%:*}
  if [[ $h =~ ^[0-9.]+$ || $h == *:* ]]; then echo "$h"; return; fi
  if command -v getent >/dev/null 2>&1; then
    ip=$(getent ahostsv4 "$h" 2>/dev/null | awk 'NR==1{print $1}')
    [ -z "$ip" ] && ip=$(getent ahosts "$h" 2>/dev/null | awk 'NR==1{print $1}')
  fi
  if [ -z "$ip" ] && command -v dig >/dev/null 2>&1; then ip=$(dig +short A "$h" | grep -E '^[0-9.]+$' | head -1); fi
  if [ -z "$ip" ] && command -v host >/dev/null 2>&1; then ip=$(host -t A "$h" 2>/dev/null | awk '/has address/{print $4; exit}'); fi
  echo "$ip"
}

# scarica un elenco IP se manca o ha piu' di 7 giorni
geo_ranges() {
  local name=$1 url=$2 f="$GEO_CACHE/$1.json"
  mkdir -p "$GEO_CACHE" 2>/dev/null || return 1
  if [ ! -s "$f" ] || [ -n "$(find "$f" -mtime +7 2>/dev/null)" ]; then
    curl -sf -m 60 -o "$f.tmp" "$url" && mv "$f.tmp" "$f" || rm -f "$f.tmp"
  fi
  [ -s "$f" ] && echo "$f"
}

# IP + file elenco -> "region|servizio" del prefisso piu' specifico (solo IPv4)
geo_match_ranges() {
  local ip=$1 file=$2 kind=$3
  [[ $ip =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || return
  awk -v ip="$ip" -v kind="$kind" '
    function toint(a,  p){ split(a,p,"."); return ((p[1]*256+p[2])*256+p[3])*256+p[4] }
    function val(line){ sub(/^[^:]*:[ ]*"/,"",line); sub(/".*/,"",line); return line }
    BEGIN{ n=toint(ip); best=-1 }
    kind=="aws" && /"ip_prefix"/ { cidr=val($0); next }
    kind=="aws" && /"region"/    { reg=val($0); next }
    kind=="aws" && /"service"/   { svc=val($0); check(); next }
    kind=="gcp" && /"ipv4Prefix"/{ cidr=val($0); next }
    kind=="gcp" && /"service"/   { svc=val($0); next }
    kind=="gcp" && /"scope"/     { reg=val($0); check(); next }
    function check(  c,net,bits,size){
      if(cidr=="") return
      split(cidr,c,"/"); net=toint(c[1]); bits=c[2]+0; size=2^(32-bits)
      if(n>=net && n<net+size){
        if(bits>best || (bits==best && bestsvc=="AMAZON" && svc!="AMAZON")){ best=bits; bestreg=reg; bestsvc=svc }
      }
      cidr=""
    }
    END{ if(best>=0) print bestreg "|" bestsvc }' "$file"
}

# estrae un campo dal JSON di ipwho.is (una sola riga) senza jq
geo_json() {
  local json=$1 key=$2 v
  if command -v jq >/dev/null 2>&1; then
    v=$(printf '%s' "$json" | jq -r "$key // empty" 2>/dev/null); printf '%s' "$v"; return
  fi
  key=${key##*.}
  v=$(printf '%s' "$json" | grep -o "\"$key\":\"[^\"]*\"" | head -1 | cut -d'"' -f4)
  [ -z "$v" ] && v=$(printf '%s' "$json" | grep -oE "\"$key\":-?[0-9.]+" | head -1 | cut -d: -f2)
  printf '%s' "$v"
}

# geo_lookup <host|ip>  -> imposta le variabili GEO_* (GEO_ERR se fallisce)
geo_lookup() {
  local target=$1 json p
  GEO_TARGET=$target GEO_IP="" GEO_COUNTRY="" GEO_CC="" GEO_FLAG="" GEO_CITY="" GEO_REGION="" GEO_LAT="" GEO_LON=""
  GEO_TZ="" GEO_ASN="" GEO_ORG="" GEO_ISP="" GEO_PROVIDER="" GEO_KIND="" GEO_CLOUD_REGION="" GEO_CLOUD_SERVICE="" GEO_ERR=""
  if [ "$target" = "--self" ]; then GEO_IP=""; else GEO_IP=$(geo_resolve "$target"); fi
  if [ "$target" != "--self" ] && [ -z "$GEO_IP" ]; then GEO_ERR="nome non risolto / name not resolved"; return 1; fi
  if [ -n "$GEO_IP" ] && geo_is_private "$GEO_IP"; then GEO_ERR="IP privato / private IP"; GEO_KIND="private"; return 1; fi
  json=$(curl -sf -m 15 "$GEO_API$GEO_IP") || { GEO_ERR="ipwho.is non raggiungibile / unreachable"; return 1; }
  [ "$(geo_json "$json" .success)" = "false" ] && { GEO_ERR="$(geo_json "$json" .message)"; return 1; }
  GEO_IP=$(geo_json "$json" .ip)
  GEO_COUNTRY=$(geo_json "$json" .country);  GEO_CC=$(geo_json "$json" .country_code)
  GEO_FLAG=$(geo_json "$json" .flag.emoji);   GEO_CITY=$(geo_json "$json" .city)
  GEO_REGION=$(geo_json "$json" .region);     GEO_LAT=$(geo_json "$json" .latitude); GEO_LON=$(geo_json "$json" .longitude)
  GEO_TZ=$(geo_json "$json" .timezone.id)
  [ -z "$GEO_TZ" ] && GEO_TZ=$(printf '%s' "$json" | grep -o '"timezone":{"id":"[^"]*"' | cut -d'"' -f6)
  GEO_ASN=$(geo_json "$json" .connection.asn); GEO_ORG=$(geo_json "$json" .connection.org); GEO_ISP=$(geo_json "$json" .connection.isp)
  p=$(geo_asn_provider "$GEO_ASN"); [ -z "$p" ] && p=$(geo_org_provider "$GEO_ORG $GEO_ISP")
  GEO_PROVIDER=${p%%|*}; GEO_KIND=${p##*|}
  local f m
  case "$GEO_PROVIDER" in
    "Amazon Web Services")
      f=$(geo_ranges aws "$AWS_URL") && m=$(geo_match_ranges "$GEO_IP" "$f" aws)
      if [ -n "$m" ]; then
        GEO_CLOUD_REGION=${m%%|*}; GEO_CLOUD_SERVICE=${m##*|}
        if [ "$GEO_CLOUD_SERVICE" = CLOUDFRONT ] || [ "$GEO_CLOUD_REGION" = GLOBAL ]; then GEO_PROVIDER="Amazon CloudFront"; GEO_KIND=cdn; fi
      fi ;;
    "Google Cloud"|"Google")
      f=$(geo_ranges gcp "$GCP_URL") && m=$(geo_match_ranges "$GEO_IP" "$f" gcp)
      if [ -n "$m" ]; then GEO_PROVIDER="Google Cloud"; GEO_KIND=cloud; GEO_CLOUD_REGION=${m%%|*}; GEO_CLOUD_SERVICE=${m##*|}; fi ;;
  esac
  [ -z "$GEO_KIND" ] && GEO_KIND=other
  return 0
}

geo_kind_label() {
  case "$1" in
    cloud) echo "cloud pubblico / public cloud" ;; cdn) echo "CDN" ;; hosting) echo "hosting" ;;
    isp) echo "operatore di rete / network operator" ;; google) echo "servizi Google / Google services" ;;
    private) echo "IP privato / private IP" ;; *) echo "rete non classificata / unclassified network" ;;
  esac
}

geo_print() {
  local rn; rn=$(geo_region_name "$GEO_CLOUD_REGION")
  if [ -n "$GEO_ERR" ]; then printf '%s  %s  ✗ %s\n' "$GEO_TARGET" "$GEO_IP" "$GEO_ERR"; return; fi
  printf '%s%s%s  %s\n' "${G_B}" "$GEO_TARGET" "${G_N}" "$GEO_IP"
  printf '  posizione / location .... %s %s%s (%s)\n' "$GEO_FLAG" "${GEO_CITY:+$GEO_CITY, }" "$GEO_COUNTRY" "$GEO_CC"
  [ -n "$GEO_REGION" ] && printf '  regione / region ........ %s · %s\n' "$GEO_REGION" "$GEO_TZ"
  [ -n "$GEO_LAT" ] && printf '  mappa / map ............. https://www.openstreetmap.org/?mlat=%s&mlon=%s\n' "$GEO_LAT" "$GEO_LON"
  printf '  provider ................ %s%s%s  [%s]\n' "${G_A}" "${GEO_PROVIDER:-?}" "${G_N}" "$(geo_kind_label "$GEO_KIND")"
  [ -n "$GEO_CLOUD_REGION" ] && printf '  region cloud ............ %s%s%s\n' "$GEO_CLOUD_REGION" "${rn:+ ($rn)}" "$([ -n "$GEO_CLOUD_SERVICE" ] && [ "$GEO_CLOUD_SERVICE" != AMAZON ] && echo " · $GEO_CLOUD_SERVICE")"
  printf '  ASN / organizzazione .... AS%s · %s\n' "$GEO_ASN" "$GEO_ORG"
  [ "$GEO_KIND" = cdn ] && printf '  %snota: IP di una CDN, la posizione e'"'"' quella del nodo piu'"'"' vicino, non del server d'"'"'origine%s\n' "${G_Y}" "${G_N}"
}

geo_csv_header() { echo "target;ip;paese;cc;citta;regione;lat;lon;fuso;asn;organizzazione;provider;tipo;region_cloud;servizio_cloud;errore"; }
geo_csv() {
  printf '%s;%s;%s;%s;%s;%s;%s;%s;%s;%s;%s;%s;%s;%s;%s;%s\n' "$GEO_TARGET" "$GEO_IP" "$GEO_COUNTRY" "$GEO_CC" "$GEO_CITY" "$GEO_REGION" \
    "$GEO_LAT" "$GEO_LON" "$GEO_TZ" "$GEO_ASN" "${GEO_ORG//;/,}" "$GEO_PROVIDER" "$GEO_KIND" "$GEO_CLOUD_REGION" "$GEO_CLOUD_SERVICE" "$GEO_ERR"
}

if [ -t 1 ]; then G_B=$'\e[1m'; G_A=$'\e[32m'; G_Y=$'\e[33m'; G_N=$'\e[0m'; else G_B=; G_A=; G_Y=; G_N=; fi

# ---- uso diretto (non quando il file viene incluso con '.') ----
if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  set -u
  CSV=0; LIST=()
  while [ $# -gt 0 ]; do
    case "$1" in
      --csv) CSV=1 ;;
      --self) LIST+=("--self") ;;
      -f) shift; mapfile -t -O "${#LIST[@]}" LIST < <(grep -vE '^\s*(#|$)' "$1") ;;
      -h|--help) sed -n '2,20p' "$0"; exit 0 ;;
      *) LIST+=("$1") ;;
    esac
    shift
  done
  [ ${#LIST[@]} -eq 0 ] && { echo "uso: $0 [--csv] host|ip ... | -f file | --self"; exit 2; }
  [ $CSV -eq 1 ] && geo_csv_header
  RC=0
  for x in "${LIST[@]}"; do
    geo_lookup "$x" || RC=1
    [ "$x" = "--self" ] && GEO_TARGET="$(hostname 2>/dev/null || echo self)"
    if [ $CSV -eq 1 ]; then geo_csv; else geo_print; echo; fi
  done
  exit $RC
fi
