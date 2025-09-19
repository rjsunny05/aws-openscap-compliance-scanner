#!/bin/bash
# A parameterized version of your script for Jenkins

set -x

# Parameters passed from Jenkins
WORKSPACE="$1"
SSH_KEY_FILE="$2"
TARGET_OS="$3" # e.g., "AmazonLinux2", "CentOS7.9", "Ubuntu22.04"

# Derived Variables
SSM_FILE="$WORKSPACE/ssm_inventory.csv"
REPORT_DEST="$WORKSPACE/openscap_reports"
PROFILES_DIR="$WORKSPACE/profiles" # Assumes 'profiles' folder is in your git repo

# Create the reports directory
mkdir -p "$REPORT_DEST"

# --- Part 1: Inventory Collection ---
echo "[INFO] Fetching instance metadata..."
echo "InstanceName,PrivateIP,PlatformName,PlatformVersion" > "$SSM_FILE"

# Fetch EC2 Name and IP
declare -A IP_NAME_MAP
while IFS=$'\t' read -r instance_id name private_ip; do
    if [[ -n "$private_ip" && -n "$name" ]]; then
        IP_NAME_MAP["$private_ip"]="$name"
    fi
done < <(aws ec2 describe-instances \
    --query 'Reservations[].Instances[?State.Name==`running`].[InstanceId,Tags[?Key==`Name`]|[0].Value,PrivateIpAddress]' \
    --output text)

# Fetch SSM info
while IFS=$'\t' read -r instance_id platform_name platform_version private_ip; do
    name="${IP_NAME_MAP[$private_ip]:-unknown}"
    if [[ "$name" != "unknown" && -n "$platform_name" && -n "$platform_version" ]]; then
        echo "$name,$private_ip,\"$platform_name\",\"$platform_version\"" >> "$SSM_FILE"
    fi
done < <(aws ssm describe-instance-information \
    --filters "Key=PingStatus,Values=Online" \
    --query 'InstanceInformationList[*].[InstanceId,PlatformName,PlatformVersion,IPAddress]' \
    --output text | grep -v 'Windows')

echo "[DONE] Inventory saved to $SSM_FILE"

# --- Part 2: OS-Specific Scanning Logic ---
# This function contains the scanning logic to avoid repetition.
run_scan() {
    local os_name="$1"
    local os_version="$2"
    local ssh_user="$3"
    local folder_name="$4"
    local oscap_profile="$5"
    local tailoring_file="$6"
    local tailoring_id="$7"
    local ssg_file="$8"

    echo ""
    echo "[INFO] Starting OpenSCAP for $os_name $os_version instances..."

    tail -n +2 "$SSM_FILE" | while IFS=',' read -r name ip platform version; do
        platform=$(echo "$platform" | tr -d '"')
        version=$(echo "$version" | tr -d '"')

        if [[ "$platform" == "$os_name" && "$version" == "$os_version" ]]; then
            echo "[TRY] $name ($ip)"
            if ssh -n -i "$SSH_KEY_FILE" -o StrictHostKeyChecking=no -o ConnectTimeout=10 "$ssh_user@$ip" "echo SSH successful" 2>/dev/null; then
                echo "[OK] SSH successful to $ip as $ssh_user"
                
                # Copy, Scan, Patch, Rescan logic goes here...
                # This part is simplified for brevity but you would include the full
                # scp, oscap, sed, scp-back logic from your original script.
                echo "[COPY] Copying folder $folder_name to $ip:/tmp/ ..."
                scp -i "$SSH_KEY_FILE" -o StrictHostKeyChecking=no -r "$PROFILES_DIR/$folder_name" "$ssh_user@$ip:/tmp/"
                
                echo "[SCAN] Running OpenSCAP scan..."
                ssh -n -i "$SSH_KEY_FILE" "$ssh_user@$ip" \
                "sudo oscap xccdf eval --profile $oscap_profile --report /tmp/report_${ip}.html $ssg_file"

                echo "[SCP] Copying report to $REPORT_DEST..."
                scp -i "$SSH_KEY_FILE" -o StrictHostKeyChecking=no "$ssh_user@$ip:/tmp/report_${ip}.html" "$REPORT_DEST/"

                echo "[CLEANUP] Removing report from remote server..."
                ssh -n -i "$SSH_KEY_FILE" "$ssh_user@$ip" "sudo rm -f /tmp/report_${ip}.html"

                echo "[OK] Completed for $ip"
            else
                echo "[FAIL] SSH failed for $ip"
            fi
        fi
    done
}


# --- Part 3: Controller - Run scan for the selected OS ---
case "$TARGET_OS" in
    "AmazonLinux2")
        run_scan "Amazon Linux" "2" "ec2-user" "customAmazon2" \
        "xccdf_org.ssgproject.content_profile_pci-dss_customized" \
        # ... other oscap args
        ;;
    "CentOS7.9")
        run_scan "CentOS Linux" "7.9.2009" "centos" "customCentos7_9_2009" \
        "xccdf_org.ssgproject.content_profile_pci-dss2" \
        # ... other oscap args
        ;;
    "Ubuntu22.04")
        run_scan "Ubuntu" "22.04" "ubuntu" "customUbuntu22.04" \
        "xccdf_org.ssgproject.content_profile_standard_customized" \
        # ... other oscap args
        ;;
    *)
        echo "[ERROR] Unknown or unsupported OS: $TARGET_OS"
        exit 1
        ;;
esac

echo "All scans for the selected OS are complete."
