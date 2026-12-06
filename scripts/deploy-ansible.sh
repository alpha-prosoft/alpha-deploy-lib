#!/bin/bash

set -euxo pipefail

echo "Started deploy.sh"

export ResourceName=${1}
echo "ResourceName ${ResourceName}"

export EnvironmentNameUpper=${2}
echo "EnvironmentNameUpper ${EnvironmentNameUpper}"

echo "Checking current user"
id

echo "Docker socket permissions"
ls -la /var/run/docker.sock

echo "Prepare request directory"
export work_dir="$(mktemp -d)"
mkdir -p $work_dir

echo "We are running inside ${work_dir}"

echo "Setting up ansible directories"
mkdir -p $work_dir/group_vars


if [[ -z "SESSION_TOKEN" ]]; then
  SESSION_TOKEN=$(curl -s -X PUT "http://169.254.169.254/latest/api/token" -H "X-aws-ec2-metadata-token-ttl-seconds: 21600")
  CURRENT_ROLE=$(curl -H "X-aws-ec2-metadata-token: $SESSION_TOKEN" http://169.254.169.254/latest/meta-data/iam/security-credentials/)
  curl -o security-credentials.json -H "X-aws-ec2-metadata-token: $SESSION_TOKEN" \
        http://169.254.169.254/latest/meta-data/iam/security-credentials/${CURRENT_ROLE}/


  export PIPELINE_AWS_ACCESS_KEY_ID=$(cat security-credentials.json | jq -r '.AccessKeyId')
  export PIPELINE_AWS_SECRET_ACCESS_KEY=$(cat security-credentials.json | jq -r '.SecretAccessKey')
  export PIPELINE_AWS_SESSION_TOKEN=$(cat security-credentials.json | jq -r '.Token')
  export PIPELINE_ACCOUNT_ID=$(curl -s http://169.254.169.254/latest/dynamic/instance-identity/document | jq -r '.accountId')

  echo "Assuming role in target account"
  SESSION=$(aws sts assume-role \
            --role-arn arn:aws:iam::${TargetAccountId}:role/DeliveryRole \
            --role-session-name "${ResourceName}-deployment-${BUILD_ID}" \
            --endpoint https://sts.${AWS_DEFAULT_REGION}.amazonaws.com \
            --region ${AWS_DEFAULT_REGION})

  export AWS_ACCESS_KEY_ID=$(echo $SESSION | jq -r '.Credentials.AccessKeyId')
  export AWS_SECRET_ACCESS_KEY=$(echo $SESSION | jq -r '.Credentials.SecretAccessKey')
  export AWS_SESSION_TOKEN=$(echo $SESSION | jq -r '.Credentials.SessionToken')

fi

aws ssm get-parameter \
       --name "/install/config" \
       --with-decryption \
       --query 'Parameter.Value' \
       --output text > /tmp/config.json || echo "{}" > /tmp/config.json

echo "#### Deployment config: "
cat /tmp/config.json
echo "###################"


vpc_filter="aws-controltower-"
if [[ ! -z "$(cat /tmp/config.json | jq -r '.deployer."vpc-filter" // empty')" ]]; then 
   vpc_filter="$(cat /tmp/config.json | jq -r '.deployer."vpc-filter"')"
fi
echo "Fetching VPC data using filter: ${vpc_filter}"
VPC_ID=$(aws ec2 describe-vpcs \
           --query "Vpcs[*].VpcId" \
           --filter "Name=tag:Name,Values=${vpc_filter}*" \
           --output text)

VPC_CIDR=$(aws ec2 describe-vpcs \
             --query "Vpcs[*].CidrBlock" \
             --filter "Name=tag:Name,Values=${vpc_filter}*"  \
             --output text)


echo "Fetching subnets"
SUBNET_IDS=$(aws ec2 describe-subnets \
    --query "Subnets[*].{Id:SubnetId,Name:Tags[?Key=='Name']|[0].Value}" \
    --output text | awk '{printf $1":"$2"\n"}')

echo "Fetching subnet CIRDs"
SUBNET_CIDRS=$(aws ec2 describe-subnets \
    --query "Subnets[*].{Name:Tags[?Key=='Name']|[0].Value,Cidr:CidrBlock}" \
    --output text | awk '{printf $1":"$2"\n"}')
    
RESULT_SUBNETS=$(for i in $SUBNET_IDS; do echo "\"${i##*-}\" : \"${i%%:*}\","; done)
RESULT_SUBNET_CIDRS=$(for i in $SUBNET_CIDRS; do echo "\"${i##*-}Cidr\" : \"${i%%:*}\","; done)

echo "List hosted zones since this usally beaks the build"
aws route53 list-hosted-zones \
        --query 'HostedZones[*].[Name,Config.PrivateZone,Name]' \
        --output text

hosted_zone_filter="alpha-prosoft"
echo "Hosted zone filter: ${hosted_zone_filter}"
if [[ ! -z "$(cat /tmp/config.json | jq -r '.deployer.hostedZoneFilter // empty')" ]]; then 
   hosted_zone_filter="$(cat /tmp/config.json | jq -r '.deployer.hostedZoneFilter')"
fi

# select_hosted_zone <list-hosted-zones json> <private: true|false> <filter> <environment name, lower case>
# Prints "<id> <name>" of the one zone of the environment: of the zones whose name contains the filter, the
# parent (a zone below another matching zone is never chosen); of several parents the one named
# <environment>.…; nothing when no zone matches. Fails, naming the candidates, when it cannot tell.
select_hosted_zone() {
  jq -r --argjson private "$2" --arg filter "$3" --arg environment "$4" '
    [.HostedZones[] | select(.Config.PrivateZone == $private) | select(.Name | contains($filter))] as $matching
    | [$matching[] | . as $zone
       | select(any($matching[]; . as $other | $zone.Name | endswith("." + $other.Name)) | not)] as $parents
    | [$parents[] | select(.Name | startswith($environment + "."))] as $named
    | if ($parents | length) <= 1 then $parents
      elif ($named | length) == 1 then $named
      else error("Cannot tell which hosted zone (private: \($private)) matching \"\($filter)\" is the one of \($environment): \([$parents[].Name] | join(", ")). Set deployer.hostedZoneFilter to tell them apart.")
      end
    | .[] | "\(.Id) \(.Name)"' <<< "$1"
}

HOSTED_ZONES=$(aws route53 list-hosted-zones --output json)

PRIVATE_HOSTED_ZONE=$(select_hosted_zone "${HOSTED_ZONES}" true "${hosted_zone_filter}" "${EnvironmentNameUpper,,}")
PRIVATE_HOSTED_ZONE=${PRIVATE_HOSTED_ZONE:-NoZone NoZone}
PRIVATE_HOSTED_ZONE_ID=${PRIVATE_HOSTED_ZONE% *}
PRIVATE_HOSTED_ZONE_NAME=${PRIVATE_HOSTED_ZONE#* }

PUBLIC_HOSTED_ZONE=$(select_hosted_zone "${HOSTED_ZONES}" false "${hosted_zone_filter}" "${EnvironmentNameUpper,,}")
if [[ -z "${PUBLIC_HOSTED_ZONE}" ]]; then
  echo "No public hosted zone matches \"${hosted_zone_filter}\"" >&2
  exit 1
fi
PUBLIC_HOSTED_ZONE_ID=${PUBLIC_HOSTED_ZONE% *}
PUBLIC_HOSTED_ZONE_NAME=${PUBLIC_HOSTED_ZONE#* }


aws ec2 describe-route-tables --query 'RouteTables[].{Name:Tags[?Key=='\''Name'\'']|[0].Value, Id:RouteTableId}' --output text
aws ec2 describe-route-tables --query 'RouteTables[].{Name:Tags[?Key=='\''Name'\'']|[0].Value, Id:RouteTableId}' --output text | grep -vi None
aws ec2 describe-route-tables --query 'RouteTables[].{Name:Tags[?Key=='\''Name'\'']|[0].Value, Id:RouteTableId}' --output text | grep -vi None | awk '{printf $1":"$2"\n"}'

ROUTE_TABLES=$(aws ec2 describe-route-tables \
    --query "RouteTables[].{Name:Tags[?Key=='Name']|[0].Value, Id:RouteTableId}" \
    --output text | grep -vi "None" | awk '{printf $1":"$2"\n"}')
    
RESULT_ROUTE_TABLES=$(for i in $ROUTE_TABLES; do echo "\"${i##*-}\" : \"${i%%:*}\","; done)


priority="$(aws ssm get-parameter \
         --name "/priority/${ResourceName}" \
         --query 'Parameter.Value' \
         --output text 2>/dev/null || echo '')"

max_priority="$(aws ssm get-parameter \
             --name "/priority/current"  \
             --query 'Parameter.Value' \
             --output text 2>/dev/null || echo '')"

echo "Current priority ${priority}"
echo "Max priority ${max_priority}"

if [[ -z "${max_priority}" ]]; then
  max_priority=1
  aws ssm put-parameter \
    --name "/priority/current" \
    --type "String" \
    --value ${max_priority} \
    --overwrite
fi

if [[ -z "${priority}" ]]; then
  priority=$((max_priority + ( RANDOM % 10 ) + 1))
  aws ssm put-parameter \
    --name "/priority/current" \
    --type "String" \
    --value ${priority} \
    --overwrite

  aws ssm put-parameter \
    --name "/priority/${ResourceName}" \
    --type "String" \
    --value ${priority} \
    --overwrite
fi

echo "Final priority ${priority}"

if [ ! -f "/dist/artifacts.json" ]; then
 echo "{}" > /dist/artifacts.json
fi

target_access=$(cat /dist/artifacts.json | \
 jq '. + {"AWS_ACCESS_KEY_ID" :  "'$AWS_ACCESS_KEY_ID'",
          "AWS_SESSION_TOKEN" : "'$AWS_SESSION_TOKEN'",
          "AWS_SECRET_ACCESS_KEY" : "'$AWS_SECRET_ACCESS_KEY'",
          "AWS_DEFAULT_REGION" : "'${AWS_DEFAULT_REGION}'",
          }')

if [[ -z "${PIPELINE_AWS_ACCESS_KEY_ID}" ]]; then 
  pipeline_access="{}"
else
  pipeline_access=$(cat /dist/artifacts.json | \
    jq '. + {"AWS_ACCESS_KEY_ID" :  "'${PIPELINE_AWS_ACCESS_KEY_ID}'",
          "AWS_SESSION_TOKEN" : "'${PIPELINE_AWS_SESSION_TOKEN}'",
          "AWS_SECRET_ACCESS_KEY" : "'${PIPELINE_AWS_SECRET_ACCESS_KEY}'",
          "AWS_DEFAULT_REGION" : "'${AWS_DEFAULT_REGION}'",
          "AccountId" : "'${PIPELINE_ACCOUNT_ID}'",
          "ResourceName" : "'${ResourceName}'"
          }')
fi

load_balancer_scheme="internet-facing"
echo "Hosted zone filter: ${hosted_zone_filter}"
if [[ ! -z "$(cat /tmp/config.json | jq -r '.deployer.scheme // empty')" ]]; then 
   load_balancer_scheme="$(cat /tmp/config.json | jq -r '.deployer.scheme')"
fi

params=$(echo "${target_access}" | \
 jq '. + {"BuildId" : "'${BUILD_ID}'",
          "Version" : "'${BUILD_ID}'",
          "Region" : "'${AWS_DEFAULT_REGION}'",
          "VPCId" : "'${VPC_ID}'",
          "VPCCidr" : "'${VPC_CIDR}'",
          '"${RESULT_SUBNETS}"'
          '"${RESULT_SUBNET_CIDRS}"'
          '"${RESULT_ROUTE_TABLES}"'
          "AccountId" : "'${TargetAccountId}'",
	  "LoadBalancerScheme": "'${load_balancer_scheme}'",
          "Priority" : "'${priority}'",
          "PrivateHostedZoneName" : "'${PRIVATE_HOSTED_ZONE_NAME%.*}'",
          "PrivateHostedZoneId" : "'${PRIVATE_HOSTED_ZONE_ID##*/}'",
          "PublicHostedZoneName" : "'${PUBLIC_HOSTED_ZONE_NAME%.*}'",
          "PublicHostedZoneId" : "'${PUBLIC_HOSTED_ZONE_ID##*/}'",
          "EnvironmentNameUpper" : "'${EnvironmentNameUpper}'",
          "EnvironmentNameLower" : "'${EnvironmentNameUpper,,}'",
          "DeploymentS3BucketName" : "'${TargetAccountId}-${EnvironmentNameUpper,,}-deployment'",
          "RuntimeImage" : "'${ResourceName}-runtime-image:${BUILD_ID}'",
          "HostedZoneName" : "'${PUBLIC_HOSTED_ZONE_NAME}'",
          "ResourceName" : "'${ResourceName}'"
           }')




echo '{ "params" : '${params}', 
        "pipeline_params" : '${pipeline_access}', 
        "resource_tags" : {} }' > $work_dir/group_vars/all.json

correction_script=$(mktemp)
cat > ${correction_script} <<EOF
import sys 
import json

config_file=sys.argv[1]
out_file=sys.argv[2]


with open(out_file) as out:
  group_vars = json.load(out)
  data = group_vars["params"]
  

with open(config_file) as config: 
  config = json.load(config)

print("Checking for config")
with open(out_file, "w") as out:
  if "deployer" in config and "paramsSubstitutions" in config["deployer"]:
    print("Found deployment config")
    if "paramsSubstitutions" in config["deployer"]:
      print("Found substitutions")
      substitutions = config["deployer"]["paramsSubstitutions"]
      new_data = {}
      for key, value in data.items():
        if key in substitutions:
          new_key = substitutions[key]
          print(f"Substituting: {key} for {new_key}")
          new_data[new_key] = value
        else:
          new_data[key] = value  
      group_vars["params"] = new_data

  if "deployer" in config and "oidc" in config["deployer"]:
    print("Found OIDC config")
    oidc = config["deployer"]["oidc"]
    attribute_mapping = oidc.get("attributeMapping", {})
    provider_details = oidc.get("providerDetails", {})
    params = group_vars["params"]

    params["OidcProviderName"] = oidc.get("providerName")

    params["OidcAttributeMappingEmail"] = attribute_mapping.get("email")
    params["OidcAttributeMappingName"] = attribute_mapping.get("name")
    params["OidcAttributeMappingProfile"] = attribute_mapping.get("profile")
    params["OidcAttributeMappingUsername"] = attribute_mapping.get("username")

    params["OidcProviderDetailsClientId"] = provider_details.get("clientId")
    params["OidcProviderDetailsClientSecret"] = provider_details.get("clientSecret")
    params["OidcProviderDetailsAuthorizedScopes"] = provider_details.get("authorizedScopes", "openid email profile")
    params["OidcProviderDetailsOidcIssuer"] = provider_details.get("oidcIssuer")
    params["OidcProviderDetailsAttributeRequestMethod"] = provider_details.get("attributeRequestMethod", "GET")

  json.dump(group_vars, out)
EOF

python3 ${correction_script} /tmp/config.json $work_dir/group_vars/all.json 

echo "#### Final params in group_vars/all.json #############" 
jq '.' $work_dir/group_vars/all.json
echo "######################################################"

echo "Executing ansible deployment"

export ANSIBLE_FORCE_COLOR=true

echo "localhost" > "$work_dir/inventory"
cp /etc/ansible/ansible.cfg ./ansible.cfg

echo "callbacks_enabled = profile_tasks" >> ./ansible.cfg
ANSIBLE_CONFIG="$(pwd)/ansible.cfg"
export ANSIBLE_CONFIG

echo "### <ansible-config> ###"""
cat $ANSIBLE_CONFIG
echo "### </ansible-config> ###"""

# Add here invocation of deploy.py AI!
echo "Executing python deployment script"                                                  
python3 $HOME/scripts/deploy.py \
    --service-name "${ResourceName}" \
    --environment "${EnvironmentNameLower}" \
    --region "${AWS_DEFAULT_REGION}" \
    --version "${BUILD_ID}" \
    --parameters-file "$work_dir/group_vars/all.json"                           

