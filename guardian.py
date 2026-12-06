import csv
import os
import time
import yaml

from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from netmiko import ConnectHandler

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# Load desired state
with open(os.path.join(BASE_DIR, "desired_state.yaml")) as file:
    POLICY = yaml.safe_load(file)

# Load Ansible inventory
with open(os.path.join(BASE_DIR, "inventory.yaml")) as file:
    INVENTORY = yaml.safe_load(file)


# Guardian settings
POLL_INTERVAL = POLICY["guardian"]["poll_interval"]
MAX_HEAL_ATTEMPTS = POLICY["guardian"]["max_heal_attempts"]

NPM = POLICY["npm_045"]
SYSLOG = str(POLICY["syslog_server"])


LOOPBACK = POLICY["router_policy"]["loopback"]
VLAN = POLICY["switch_policy"]["vlan"]

LOG_FILE = os.path.join(BASE_DIR, "monitoring_log_045.csv")

# Load devices and inherited Ansible variables
def load_devices():
    devices = []

    root = INVENTORY.get("all", {})
    global_vars = root.get("vars", {})
    groups = root.get("children", {})

    for group_name, group in groups.items():
        group_vars = group.get("vars", {})

        role = "router" if group_name == "routers" else "switch"
        for name, host_vars in group.get("hosts", {}).items():

            settings = {
                **global_vars,
                **group_vars,
                **host_vars
            }


            devices.append({
                "name": name,
                "role": role,
                "ip": settings.get("ansible_host"),
                "username": settings.get("ansible_user"),
                "password": settings.get("ansible_password"),
                "secret": settings.get("ansible_become_password")
            })

    return devices


DEVICES = load_devices()

# Standard result format
def make_result(code, item, expected, actual, status):
    return {
        "code": code,
        "item": item,
        "expected": str(expected),
        "actual": str(actual),
        "status": status
    }

# GS-01: Check hostname
def check_hostname(device, connection):
    output = connection.send_command(
        "show running-config | include ^hostname"
    )

    expected = device["name"] + "-" + NPM
    actual = output.strip().replace("hostname ", "")

    if not actual:
        actual = "missing"

    status = (
        "COMPLIANT" if actual == expected else "DRIFT"
    )

    return make_result(
        "GS-01", "hostname", expected, actual, status
    )


# GS-02: Check Syslog
def check_syslog(device, connection):

    output = connection.send_command(
        "show running-config | include logging host"

    )

    expected = SYSLOG
    actual = "missing"

    for line in output.splitlines():
        parts = line.strip().split()

        if len(parts) >= 3:
            if parts[0] == "logging" and parts[1] == "host":
                actual = parts[2]
                break

    status = (
        "COMPLIANT" if actual == expected else "DRIFT"
    )

    return make_result(
        "GS-02", "syslog", expected, actual, status
    )


# GS-03: Check router Loopback

def check_loopback(device, connection):


    number = LOOPBACK["number"]

    expected_ip = LOOPBACK["ip"]

    expected_desc = LOOPBACK["description"]


    output = connection.send_command(

        "show running-config | section interface Loopback{}".format(

            number

        )

    )


    if not output.strip():

        return make_result(

            "GS-03",

            "Loopback{}".format(number),

            "{} + {}".format(expected_ip, expected_desc),

            "missing",

            "DRIFT"

        )


    ip_ok = expected_ip in output

    desc_ok = expected_desc in output


    status_output = connection.send_command(

        "show ip interface brief"

    )


    interface_up = False


    for line in status_output.splitlines():


        parts = line.split()


        if parts and parts[0] == "Loopback{}".format(number):

            interface_up = (

                len(parts) >= 2

                and parts[-2].lower() == "up"

                and parts[-1].lower() == "up"

            )

            break


    actual = output.strip().replace("\n", "; ")


    if not interface_up:

        actual += "; interface shutdown or not up"

    elif not ip_ok:

        actual += "; wrong IP"

    elif not desc_ok:

        actual += "; wrong description"


    status = (

        "COMPLIANT"

        if ip_ok and desc_ok and interface_up

        else "DRIFT"

    )


    return make_result(

        "GS-03",

        "Loopback{}".format(number),

        "{} + {} + up/up".format(

            expected_ip, expected_desc

        ),

        actual,

        status

    )



# GS-04: Check switch VLAN

def check_vlan(device, connection):


    vlan_id = str(VLAN["id"])

    vlan_name = VLAN["name"]


    output = connection.send_command("show vlan brief")


    actual = "missing"

    status = "DRIFT"


    for line in output.splitlines():


        parts = line.split()


        if len(parts) >= 2 and parts[0] == vlan_id:


            actual = " ".join(parts[1:])


            status = (

                "COMPLIANT"

                if parts[1] == vlan_name

                else "DRIFT"

            )


            break


    return make_result(

        "GS-04",

        "VLAN {}".format(vlan_id),

        vlan_name,

        actual,

        status

    )



# Poll one device using one SSH session

def poll_device(device, cycle):


    rows = []

    connection = None


    try:


        connection = ConnectHandler(

            device_type="cisco_ios",

            host=device["ip"],

            username=device["username"],

            password=device["password"],

            secret=device["secret"],

            timeout=15,

            conn_timeout=15

        )


        connection.enable()


        # Check hostname and Syslog on all devices

        rows.append(check_hostname(device, connection))

        rows.append(check_syslog(device, connection))


        # Router checks Loopback

        if device["role"] == "router":

            rows.append(check_loopback(device, connection))


        # Switch checks VLAN

        else:

            rows.append(check_vlan(device, connection))


        for row in rows:


            row.update({

                "timestamp": datetime.now().strftime(

                    "%Y-%m-%d %H:%M:%S"

                ),

                "cycle": cycle,

                "device": device["name"],

                "action": "NONE"

            })


            label = (

                "OK" if row["status"] == "COMPLIANT"

                else "DRIFT"

            )


            print(

                "[{}] {} {} - {} | Expected: {} | Actual: {}".format(

                    label,

                    device["name"],

                    row["code"],

                    row["item"],

                    row["expected"],

                    row["actual"]

                )

            )


    except Exception as error:


        print(

            "[UNREACHABLE] {}: {}".format(

                device["name"], error

            )

        )


        rows.append({

            "timestamp": datetime.now().strftime(

                "%Y-%m-%d %H:%M:%S"

            ),

            "cycle": cycle,

            "device": device["name"],

            "code": "CONNECTION",

            "item": "SSH connection",

            "expected": "reachable",

            "actual": "UNREACHABLE: {}".format(error),

            "status": "UNREACHABLE",

            "action": "NONE"

        })


    finally:


        if connection:

            connection.disconnect()


    return rows



# Poll all devices in parallel

def poll_all(cycle):


    all_rows = []


    with ThreadPoolExecutor(

        max_workers=len(DEVICES)

    ) as executor:


        futures = [

            executor.submit(poll_device, device, cycle)

            for device in DEVICES

        ]


        for future in as_completed(futures):

            all_rows.extend(future.result())


    return all_rows



# Write monitoring results to CSV

def write_csv(rows):


    columns = [

        "timestamp",

        "cycle",

        "device",

        "code",

        "item",

        "expected",

        "actual",

        "status",

        "action"

    ]


    file_exists = os.path.exists(LOG_FILE)


    with open(LOG_FILE, "a", newline="") as file:


        writer = csv.DictWriter(

            file,

            fieldnames=columns

        )


        if not file_exists or os.path.getsize(LOG_FILE) == 0:

            writer.writeheader()


        writer.writerows(rows)



# Main Guardian Watch loop

def main():


    cycle = 0


    print("======================================")

    print(" AUTONOMOUS NETWORK GUARDIAN - WATCH")

    print(" Monitoring: {} devices".format(len(DEVICES)))

    print(" Poll interval: {} seconds".format(POLL_INTERVAL))

    print("======================================")


    try:


        while True:


            cycle += 1


            print("\n=== CYCLE {} ===".format(cycle))


            rows = poll_all(cycle)


            write_csv(rows)


            compliant = sum(

                1 for row in rows

                if row["status"] == "COMPLIANT"

            )


            drift = sum(

                1 for row in rows

                if row["status"] == "DRIFT"

            )


            unreachable = sum(

                1 for row in rows

                if row["status"] == "UNREACHABLE"

            )


            print("\n========== SUMMARY ==========")

            print("COMPLIANT  :", compliant)

            print("DRIFT      :", drift)

            print("UNREACHABLE:", unreachable)

            print("=============================")


            time.sleep(POLL_INTERVAL)


    except KeyboardInterrupt:


        print("\nGuardian stopped by user.")

        print("Monitoring log:", LOG_FILE)



if __name__ == "__main__":

    main()

