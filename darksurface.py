
#!/usr/bin/env python3
import pyfiglet
import socket
import os
import sys
import time
import readline
import shutil
import re
import csv
import subprocess
import json
from colorama import Fore, Style
from prompt_toolkit import prompt
from prompt_toolkit.completion import PathCompleter
from prompt_toolkit.styles import Style as PTStyle



# Global Variables
SUBDOMAIN_EXTRACT_TOOL_REGEX = re.compile(r'^(?!\*)(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}$')                                          # Regex to strictly extract only subdomains from the raw tool output 
DOMAIN_REGEX_SEEDS = re.compile(r'^(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}$')                                                          # Regex to only parse Seeds.txt
combined_file_path = None                                                                                                       # Initializing Combined subdomains file accessible by all subdomain tools
jhaddix_brute_wordlist = "/home/kali/Tools/Web-Pentesting/jhaddix-subdomain-wordlist/subdomain_bruteforce_list_jhaddix.txt"     # Jason Haddix's Bruteforce wordlist path



#CENTER TEXT
def center_text(text: str) -> str:
    """Centers text based on terminal width."""
    width = shutil.get_terminal_size().columns
    return text.center(width)



# SETUP DIRECTORIES
def setup_directories():
    base = "project/"
    dirs = {
        "subdomains": os.path.join(base, "subdomains/"),
        "js": os.path.join(base, "js/"),
        "secrets": os.path.join(base, "secrets/"),
        "raw_subdomains": os.path.join(base, "subdomains/raw_subdomains/"),
        "IP": os.path.join(base, "IP/"),
    }
    for d in dirs.values():
        os.makedirs(d, exist_ok=True)
    return dirs



#BANNER
def banner():
    # Add some space before the banner
    print("\n" * 2)

    # Main title in slant font, white, centered
    ascii_banner = pyfiglet.figlet_format("The Darkarmy", font="slant")
    for line in ascii_banner.splitlines():
        print(Style.BRIGHT + Fore.WHITE + center_text(line) + Style.RESET_ALL)

    # Space after logo
    print("\n")

    # Tagline in bold cyan, centered
    tagline = "⇨ Dark Surface Scanner ⇦"
    print(Style.BRIGHT + Fore.CYAN + center_text(tagline) + Style.RESET_ALL)

    # Space before venv check

    # Check if venv is active
    if os.getenv("VIRTUAL_ENV") is None:
        warning = "⇨ Activate python3 Virtual Environment (venv) to use this Automation script!"
        
        print(Style.BRIGHT + Fore.YELLOW + center_text(warning) + Style.RESET_ALL)
        sys.exit(1)
    else:
        print("\n")
        confirmation = "⇨ Python3 venv activated."
        print(Style.BRIGHT + Fore.YELLOW + center_text(confirmation) + Style.RESET_ALL)
        
        print("\n")

    print(Fore.RED + Style.BRIGHT + Style.DIM + "[ ⚠️  ] CAUTION: This script should not be used for illegal purpose or unauthorized hacking, you will be solely responsible for your own actions!" + Style.RESET_ALL)

    # Inform user about required tools with robot emoji, left aligned, white 
    
    print("\n")

    print(Style.BRIGHT + Fore.BLUE + "The below tools will be utilized during the script execution and should be installed prior to running the script. Install all the below tools in a Python3.11 virtual environment (venv):" + Style.RESET_ALL)
    
    print("\n")

    # List of tools (left aligned, white, with robot emoji)
    tools = [
        "Python 3.11        -> https://www.python.org/downloads/release/python-3119/",
        "Subscraper         -> https://github.com/m8sec/subscraper",
        "Subfinder          -> https://github.com/projectdiscovery/subfinder",
        "Github-Subdomains  -> https://github.com/gwen001/github-subdomains",
        "Shosubsgo          -> https://github.com/hakluke/shosubsgo",
        "crt.sh             -> https://crt.sh/",
        "FinalRecon         -> https://github.com/thewhiteh4t/finalrecon",
        "Assetfinder        -> https://github.com/tomnomnom/assetfinder",
        "Fierce             -> https://github.com/davidfowl/fierce",
        "Amass              -> https://github.com/owasp-amass/amass",
        "Fuff               -> https://github.com/hakluke/fuff",
        "dnsx               -> https://github.com/projectdiscovery/dnsx",
        "subjack            -> Update fingerprints.json file from -> https://github.com/haccer/subjack/blob/master/subjack/fingerprints.json",
        "httpx              -> https://github.com/projectdiscovery/httpx",
        "libre calc         -> https://www.libreoffice.org/",
        "nuclei             -> https://github.com/projectdiscovery/nuclei",
        "waybackurls        -> https://github.com/waybackurls/waybackurls",
        "katana             -> https://github.com/projectdiscovery/katana",
        "gau                -> https://github.com/lc/gau",
        "hakrawler          -> https://github.com/hakluke/hakrawler",
        "arjun              -> https://github.com/Arjun-Sharma/arjun",
        "getJS              -> https://github.com/003random/getjs",
        "URLFinder          -> https://github.com/projectdiscovery/urlfinder"


    ]
    
    for tool in tools:
        print(Style.BRIGHT + Fore.WHITE + f"\t\t🤖 {tool}" + Style.RESET_ALL)

    print("\n")



# PRINT TAGLINE IN CENTER OF TERMINAL
def print_tagline(tool_name):
    # Build tagline dynamically
    tagline = f"{tool_name}..."
    width = shutil.get_terminal_size().columns  # detect terminal width

    # Create full-width separator line
    line = "=" * width
    centered_tagline = tagline.center(width)

    print("\n" + Style.BRIGHT + Fore.MAGENTA + line + Style.RESET_ALL)
    print(Style.BRIGHT + Fore.MAGENTA + centered_tagline + Style.RESET_ALL)
    print(Style.BRIGHT + Fore.MAGENTA + line + Style.RESET_ALL)



# Enable tab completion for file paths
readline.parse_and_bind("tab: complete")
readline.parse_and_bind("set show-all-if-ambiguous on")
readline.parse_and_bind("set completion-ignore-case on")
#GET TARGET FILE CONTAINING SEED DOMAINS FOR TARGET
def get_target_file():
    custom_style = PTStyle.from_dict({
        'qmark': 'bold ansiblue'
    })

    # Message with star emoji styled as qmark
    message = [('class:qmark', "[+] Enter Target File Path (contains seed domains): ")]

    # Prompt with tab completion for file paths
    target_file = prompt(message, completer=PathCompleter(), style=custom_style)
    return target_file.strip()



# Parse Seeds file check for directory path valid, file exists or not, check regex, update progress bar, show success after parsing
def parse_seed_file(target_file):
    print("\n")

    # Defensive checks
    if os.path.isdir(target_file):
        print(Style.BRIGHT + Fore.RED + "[❌] Provided path is a directory, not a file" + Style.RESET_ALL)
        sys.exit(1)
    if not os.path.isfile(target_file):
        print(Style.BRIGHT + Fore.RED + "[❌] File not found" + Style.RESET_ALL)
        sys.exit(1)

    seeds = []
    try:
        with open(target_file, "r") as f:
            lines = f.read().splitlines()

        total = len(lines)
        if total == 0:
            print(Style.BRIGHT + Fore.RED + "[❌] File is empty" + Style.RESET_ALL)
            sys.exit(1)

        # Parse line by line and update progress bar
        for idx, line in enumerate(lines, start=1):
            line = line.strip()

            # Validate with global regex
            if not DOMAIN_REGEX_SEEDS.match(line):
                print(Style.BRIGHT + Fore.RED + "[❌] Invalid domain format in seeds file" + Style.RESET_ALL)
                sys.exit(1)

            seeds.append(line)

            # Progress bar update
            percent = int((idx / total) * 100)
            bar_length = 40
            filled = int(bar_length * idx / total)
            bar = "█" * filled + "-" * (bar_length - filled)
            sys.stdout.write(Fore.WHITE + f"\rLoading: |{bar}| {percent}% " + Style.RESET_ALL)
            sys.stdout.flush()

        print("\n" * 2 + Style.BRIGHT + Fore.GREEN + "[+]" + Style.RESET_ALL + Style.BRIGHT + " Seed Domains parsed successfully!" + Style.RESET_ALL)
        return seeds

    except FileNotFoundError:
        print(Style.BRIGHT + Fore.RED + "[❌] Target file not found" + Style.RESET_ALL)
        sys.exit(1)



# EXECUTE SUBDOMANIZER FOR EACH SEED
def run_subdomainizer(seeds, dirs):
    print_tagline("Executing Subdomainizer")

    # Paths for single raw + single cleaned files
    raw_file_path = os.path.join(dirs["raw_subdomains"], "subdomainizer_raw.txt")
    clean_file_path = os.path.join(dirs["subdomains"], "subdomainizer_subdomains.txt")

    # Create all_combined_subdomains.txt in /subdomains directory
    combined_file_path = os.path.join(dirs["subdomains"], "all_combined_subdomains.txt")

    # Start fresh each run
    with open(raw_file_path, "w") as f:
        f.write("")
    with open(clean_file_path, "w") as f:
        f.write("")

    for domain in seeds:

        cmd = [
            "python3", "/usr/local/bin/subdomanizer",
            "-u", f"https://{domain}",
            "--gittoken", "YOUR_GIT_TOKEN_HERE",
            "-g", "-san", "all"
        ]

        try:
            result = subprocess.run(cmd, capture_output=True, text=True, check=True)

            # --- Append raw output ---
            with open(raw_file_path, "a") as f:
                f.write(result.stdout + "\n")

            # --- Extract only valid subdomains ---
            found_subdomains = [
                line.strip() for line in result.stdout.splitlines()
                if SUBDOMAIN_EXTRACT_TOOL_REGEX.match(line.strip())
            ]

            # --- Filter relevant subdomains (strictly ending with the seed domain) ---
            filtered_subdomains = [
                sub for sub in found_subdomains if sub.endswith(f".{domain}")
            ]

            # --- Append cleaned subdomains ---
            with open(clean_file_path, "a") as f:
                for sub in filtered_subdomains:
                    f.write(sub + "\n")
            
            # --- Append to universal combined file ---
            with open(combined_file_path, "w") as f:
                for sub in filtered_subdomains:
                    f.write(sub + "\n")

            # --- Print cleaned subdomains inline ---
            print(Style.BRIGHT + Fore.CYAN + f"\n[🌐] Subdomains for {domain}:" + Style.RESET_ALL)
            if filtered_subdomains:
                for sub in filtered_subdomains:
                    print("     " + sub)
                print(Style.BRIGHT + Fore.BLUE + f"\n[+] Total Subdomains: {len(filtered_subdomains)}" + Style.RESET_ALL)
            else:
                print(Style.BRIGHT + Fore.RED + f"\n[!] No relevant subdomains found." + Style.RESET_ALL)

        except subprocess.CalledProcessError:
            print(Style.BRIGHT + Fore.RED + f"\n[!] Failed for {domain}" + Style.RESET_ALL)




# EXECUTE SUBSCRAPER FOR EACH SEED
def run_subscraper(seeds, dirs):
    print_tagline("Executing Subscraper")

    # Master combined file (never overwrite, always append)
    master_combined_file = os.path.join(dirs["subdomains"], "all_combined_subdomains.txt")

    # Per-tool combined file (reset once at start of tool run)
    subscraper_combined_file = os.path.join(dirs["subdomains"], "subscraper_subdomains.txt")
    with open(subscraper_combined_file, "w") as f:
        f.write("")

    for domain in seeds:
        # Per-domain raw output file
        raw_file_path = os.path.join(
            dirs["raw_subdomains"], f"subscraper-{domain}-subdomains.txt"
        )

        # Reset per-domain raw file
        with open(raw_file_path, "w") as f:
            f.write("")

        # Run Subscraper for this seed
        cmd = ["subscraper", "-d", domain, "-r", "-silent"]

        try:
            result = subprocess.run(cmd, capture_output=True, text=True, check=False)

            # --- Save raw output ---
            with open(raw_file_path, "w") as f:
                f.write(result.stdout + "\n")

            # --- Extract valid subdomains (filtered strictly to this seed domain) ---
            found_subdomains = [
                line.strip() for line in result.stdout.splitlines()
                if SUBDOMAIN_EXTRACT_TOOL_REGEX.match(line.strip())
                and line.strip().endswith(f".{domain}")
            ]

            # --- Append to per-tool combined file ---
            with open(subscraper_combined_file, "a") as f:
                for sub in found_subdomains:
                    f.write(sub + "\n")

            # --- Print results inline ---
            print(Style.BRIGHT + Fore.CYAN + f"\n[🌐] Subdomains for {domain}:" + Style.RESET_ALL)
            if found_subdomains:
                for sub in found_subdomains:
                    print("     " + sub)
                print(Style.BRIGHT + Fore.BLUE + f"\n[+] Total Subdomains: {len(found_subdomains)}" + Style.RESET_ALL)
            else:
                print(Style.BRIGHT + Fore.RED + f"\n[!] No subdomains found." + Style.RESET_ALL)

        except Exception as e:
            print(Style.BRIGHT + Fore.RED + f"\n[!] Subscraper failed for {domain}: {e}" + Style.RESET_ALL)

    # After all seeds are processed, append per-tool combined file into master combined file
    with open(subscraper_combined_file, "r") as src, open(master_combined_file, "a") as dest:
        for line in src:
            dest.write(line)
    
    # Show updated master count
    with open(master_combined_file, "r") as f:
        all_lines = [line.strip() for line in f if line.strip() and not line.startswith("#")]
        total_count = len(all_lines)
        print(Style.BRIGHT + Fore.GREEN + f"\n[⭐] Master Combined Subdomains file count: {total_count}" + Style.RESET_ALL)



# EXECUTE SUBFINDER FOR EACH SEED
def run_subfinder(seeds, dirs):
    print_tagline("Executing Subfinder")

    # Per-tool combined file (reset once at start of tool run)
    subfinder_combined_file = os.path.join(dirs["subdomains"], "subfinder_subdomains.txt")
    with open(subfinder_combined_file, "w") as f:
        f.write("")

    # Master combined file (never overwrite, always append)
    master_combined_file = os.path.join(dirs["subdomains"], "all_combined_subdomains.txt")

    for domain in seeds:
        # Raw output file per seed (filename uses only domain name)
        seed_name = domain.split(".")[0]  # take first part before dot
        raw_file_path = os.path.join(dirs["raw_subdomains"], f"subfinder-{seed_name}.txt")

        # Reset per-domain raw file
        with open(raw_file_path, "w") as f:
            f.write("")

        # Run Subfinder
        cmd = ["subfinder", "-d", domain]

        try:
            result = subprocess.run(cmd, capture_output=True, text=True, check=False)

            # --- Save raw output ---
            with open(raw_file_path, "a") as f:
                f.write(result.stdout + "\n")

            # --- Extract valid subdomains (strictly ending with the seed domain) ---
            found_subdomains = [
                line.strip() for line in result.stdout.splitlines()
                if SUBDOMAIN_EXTRACT_TOOL_REGEX.match(line.strip())
                and line.strip().endswith(f".{domain}")
            ]

            # --- Append to per-tool combined file ---
            with open(subfinder_combined_file, "a") as f:
                for sub in found_subdomains:
                    f.write(sub + "\n")

            # --- Print results inline ---
            print(Style.BRIGHT + Fore.CYAN + f"\n[🌐] Subdomains for {domain}:" + Style.RESET_ALL)
            if found_subdomains:
                for sub in found_subdomains:
                    print("     " + sub)
                # Total count in BLUE (or whichever color you prefer)
                print(Style.BRIGHT + Fore.BLUE + f"\n[+] Total Subdomains: {len(found_subdomains)}" + Style.RESET_ALL)
            else:
                print(Style.BRIGHT + Fore.RED + f"\n[!] No subdomains found." + Style.RESET_ALL)

        except Exception as e:
            print(Style.BRIGHT + Fore.RED + f"\n[!] Subfinder failed for {domain}: {e}" + Style.RESET_ALL)

    # After all seeds processed, append per-tool combined file into master combined file
    with open(subfinder_combined_file, "r") as src, open(master_combined_file, "a") as dest:
        for line in src:
            dest.write(line)

    # Show updated master count
    with open(master_combined_file, "r") as f:
        all_lines = [line.strip() for line in f if line.strip() and not line.startswith("#")]
        total_count = len(all_lines)
        print(Style.BRIGHT + Fore.GREEN + f"\n[⭐] Master Combined Subdomains file count: {total_count}" + Style.RESET_ALL)



# EXECUTE GITHUB SUBDOMAINS FOR EACH SEED 
def run_github_subdomains(seeds, dirs):
    print_tagline("Executing Github-Subdomains")

    # Per-tool combined file (reset once at start)
    github_combined_file = os.path.join(dirs["subdomains"], "github_subdomains.txt")
    with open(github_combined_file, "w") as f:
        f.write("")

    # Master combined file (never overwrite)
    master_combined_file = os.path.join(dirs["subdomains"], "all_combined_subdomains.txt")

    for domain in seeds:
        # Raw output file per seed
        seed_name = domain.split(".")[0]  # keep only first part for filename
        raw_file_path = os.path.join(dirs["raw_subdomains"], f"github-subdomains-{seed_name}.txt")

        # Reset raw file for this seed
        with open(raw_file_path, "w") as f:
            f.write("")

        # Run Github-Subdomains
        cmd = ["github-subdomains", "-raw", "-t", "YOUR_GIT_TOKEN_HERE", "-d", domain]

        try:
            result = subprocess.run(cmd, capture_output=True, text=True, check=False)

            # Save raw output
            with open(raw_file_path, "a") as f:
                f.write(result.stdout + "\n")

            # Extract valid subdomains (strictly ending with the seed domain)
            found_subdomains = [
                line.strip() for line in result.stdout.splitlines()
                if SUBDOMAIN_EXTRACT_TOOL_REGEX.match(line.strip())
                and line.strip().endswith(f".{domain}")
            ]

            # Append to per-tool combined file
            with open(github_combined_file, "a") as f:
                for sub in found_subdomains:
                    f.write(sub + "\n")

            # Print results inline
            print(Style.BRIGHT + Fore.CYAN + f"\n[🌐] Subdomains for {domain}:" + Style.RESET_ALL)
            if found_subdomains:
                for sub in found_subdomains:
                    print("     " + sub)
                # Total count in BLUE (or whichever color you prefer)
                print(Style.BRIGHT + Fore.BLUE + f"\n[+] Total Subdomains: {len(found_subdomains)}" + Style.RESET_ALL)
            else:
                print(Style.BRIGHT + Fore.RED + f"\n[!] No subdomains found." + Style.RESET_ALL)

        except Exception as e:
            print(Style.BRIGHT + Fore.RED + f"\n[!] Github-Subdomains failed for {domain}: {e}" + Style.RESET_ALL)

    # After all seeds processed, append per-tool combined file into master combined file
    with open(github_combined_file, "r") as src, open(master_combined_file, "a") as dest:
        for line in src:
            dest.write(line)

    # Show updated master count
    with open(master_combined_file, "r") as f:
        all_lines = [line.strip() for line in f if line.strip() and not line.startswith("#")]
        total_count = len(all_lines)
        print(Style.BRIGHT + Fore.GREEN + f"\n[⭐] Master Combined Subdomains file count: {total_count}" + Style.RESET_ALL)



# EXECUTE SHOSUBSGO FOR EACH SEED 
def run_shosubsgo(seeds, dirs):
    print_tagline("Executing Shosubgo")

    # Per-tool combined file (reset once at start)
    shosubgo_combined_file = os.path.join(dirs["subdomains"], "shosubgo_subdomains.txt")
    with open(shosubgo_combined_file, "w") as f:
        f.write("")

    # Master combined file (never overwrite)
    master_combined_file = os.path.join(dirs["subdomains"], "all_combined_subdomains.txt")

    for domain in seeds:
        # Raw output file per seed
        seed_name = domain.split(".")[0]  # keep only first part for filename
        raw_file_path = os.path.join(dirs["raw_subdomains"], f"shosubgo-{seed_name}.txt")

        # Reset raw file for this seed
        with open(raw_file_path, "w") as f:
            f.write("")

        # Run Shosubgo
        cmd = ["shosubgo", "-d", domain, "-s", "YOUR_SHODAN_API_KEY_HERE"]

        try:
            result = subprocess.run(cmd, capture_output=True, text=True, check=False)

            # Save raw output
            with open(raw_file_path, "a") as f:
                f.write(result.stdout + "\n")

            # Extract valid subdomains (strictly ending with the seed domain)
            found_subdomains = [
                line.strip() for line in result.stdout.splitlines()
                if SUBDOMAIN_EXTRACT_TOOL_REGEX.match(line.strip())
                and line.strip().endswith(f".{domain}")
            ]

            # Append to per-tool combined file
            with open(shosubgo_combined_file, "a") as f:
                for sub in found_subdomains:
                    f.write(sub + "\n")

            # Print results inline
            print(Style.BRIGHT + Fore.CYAN + f"\n[🌐] Subdomains for {domain}:" + Style.RESET_ALL)
            if found_subdomains:
                for sub in found_subdomains:
                    print("     " + sub)
                # Total count in BLUE (or whichever color you prefer)
                print(Style.BRIGHT + Fore.BLUE + f"\n[+] Total Subdomains: {len(found_subdomains)}" + Style.RESET_ALL)
            else:
                print(Style.BRIGHT + Fore.RED + f"\n[!] No subdomains found." + Style.RESET_ALL)

        except Exception as e:
            print(Style.BRIGHT + Fore.RED + f"\n[!] Shosubgo failed for {domain}: {e}" + Style.RESET_ALL)

    # After all seeds processed, append per-tool combined file into master combined file
    with open(shosubgo_combined_file, "r") as src, open(master_combined_file, "a") as dest:
        for line in src:
            dest.write(line)

    # Show updated master count
    with open(master_combined_file, "r") as f:
        all_lines = [line.strip() for line in f if line.strip() and not line.startswith("#")]
        total_count = len(all_lines)
        print(Style.BRIGHT + Fore.GREEN + f"\n[⭐] Master Combined Subdomains file count: {total_count}" + Style.RESET_ALL)



# EXECUTE crt.sh FOR EACH SEED 
def run_crtsh(seeds, dirs):
    print_tagline("Executing crt.sh")

    # Raw file (reset once at start)
    crt_raw_file = os.path.join(dirs["raw_subdomains"], "crt_raw.txt")
    with open(crt_raw_file, "w") as f:
        f.write("")

    # Per-tool combined file (reset once at start)
    crt_combined_file = os.path.join(dirs["subdomains"], "crt_combined.txt")
    with open(crt_combined_file, "w") as f:
        f.write("")

    # Master combined file (never overwrite)
    master_combined_file = os.path.join(dirs["subdomains"], "all_combined_subdomains.txt")

    for domain in seeds:
        # Build crt.sh query
        url = f"https://crt.sh/?q=%25.{domain}&output=json"

        try:
            result = subprocess.run(["curl", "-s", url], capture_output=True, text=True, check=False)

            # Save raw JSON output
            with open(crt_raw_file, "a") as f:
                f.write(result.stdout + "\n")

            # Parse JSON safely
            try:
                data = json.loads(result.stdout)
            except json.JSONDecodeError:
                # crt.sh sometimes returns multiple JSON objects concatenated
                fixed = "[" + result.stdout.replace("}{", "},{") + "]"
                data = json.loads(fixed)

            # Extract valid subdomains (strictly ending with the seed domain)
            found_subdomains = []
            for entry in data:
                name_val = entry.get("name_value", "").strip()
                if SUBDOMAIN_EXTRACT_TOOL_REGEX.match(name_val) and name_val.endswith(f".{domain}"):
                    found_subdomains.append(name_val)

            # Append to per-tool combined file
            with open(crt_combined_file, "a") as f:
                for sub in found_subdomains:
                    f.write(sub + "\n")

            # Print results inline
            print(Style.BRIGHT + Fore.CYAN + f"\n[🌐] Subdomains for {domain}:" + Style.RESET_ALL)
            if found_subdomains:
                for sub in found_subdomains:
                    print("     " + sub)
                print(Style.BRIGHT + Fore.BLUE + f"\n[+] Total Subdomains: {len(found_subdomains)}" + Style.RESET_ALL)
            else:
                print(Style.BRIGHT + Fore.RED + f"\n[!] No subdomains found." + Style.RESET_ALL)

        except Exception as e:
            print(Style.BRIGHT + Fore.RED + f"\n[!] crt.sh failed for {domain}: {e}" + Style.RESET_ALL)

    # After all seeds processed, append per-tool combined file into master combined file
    with open(crt_combined_file, "r") as src, open(master_combined_file, "a") as dest:
        for line in src:
            dest.write(line)

    # Show updated master count
    with open(master_combined_file, "r") as f:
        all_lines = [line.strip() for line in f if line.strip() and not line.startswith("#")]
        total_count = len(all_lines)
        print(Style.BRIGHT + Fore.GREEN + f"\n[⭐] Master Combined Subdomains file count: {total_count}" + Style.RESET_ALL)



# EXECUTE FINAL RECON FOR EACH SEED 
def run_finalrecon(seeds, dirs):
    print_tagline("Executing FinalRecon")

    # Raw file (reset once at start)
    finalrecon_raw_file = os.path.join(dirs["raw_subdomains"], "raw_finalrecon.txt")
    with open(finalrecon_raw_file, "w") as f:
        f.write("")

    # Per-tool combined file (reset once at start)
    finalrecon_combined_file = os.path.join(dirs["subdomains"], "finalrecon_subdomains.txt")
    with open(finalrecon_combined_file, "w") as f:
        f.write("")

    # Master combined file (never overwrite)
    master_combined_file = os.path.join(dirs["subdomains"], "all_combined_subdomains.txt")

    for domain in seeds:
        # Probe both https and http
        urls = [f"https://{domain}", f"http://{domain}"]

        found_subdomains = []

        for url in urls:
            cmd = ["finalrecon", "--url", url, "--sub"]

            try:
                result = subprocess.run(cmd, capture_output=True, text=True, check=False)

                # Save raw output
                with open(finalrecon_raw_file, "a") as f:
                    f.write(result.stdout + "\n")

                # Extract valid subdomains (strictly ending with the seed domain)
                subs = [
                    line.strip() for line in result.stdout.splitlines()
                    if SUBDOMAIN_EXTRACT_TOOL_REGEX.match(line.strip())
                    and line.strip().endswith(f".{domain}")
                ]
                
                found_subdomains.extend(subs)

            except Exception as e:
                print(Style.BRIGHT + Fore.RED + f"\n[!] FinalRecon failed for {url}: {e}" + Style.RESET_ALL)

        # Append cleaned subdomains to per-tool combined file
        with open(finalrecon_combined_file, "a") as f:
            for sub in found_subdomains:
                f.write(sub + "\n")

        # Print results inline
        print(Style.BRIGHT + Fore.CYAN + f"\n[🌐] Subdomains for {domain}:" + Style.RESET_ALL)
        if found_subdomains:
            for sub in found_subdomains:
                print("     " + sub)
            print(Fore.BLUE + f"\n[+] Total Subdomains: {len(found_subdomains)}" + Style.RESET_ALL)
        else:
            print(Style.BRIGHT + Fore.RED + f"\n[!] No subdomains found." + Style.RESET_ALL)

    # After all seeds processed, append per-tool combined file into master combined file
    with open(finalrecon_combined_file, "r") as src, open(master_combined_file, "a") as dest:
        for line in src:
            dest.write(line)

    # Show updated master count
    with open(master_combined_file, "r") as f:
        all_lines = [line.strip() for line in f if line.strip() and not line.startswith("#")]
        total_count = len(all_lines)
        print(Style.BRIGHT + Fore.GREEN + f"\n[⭐] Master Combined Subdomains file count: {total_count}" + Style.RESET_ALL)



# EXECUTE ASSETFINDER FOR EACH SEED
def run_assetfinder(seeds, dirs):
    print_tagline("Executing Assetfinder")

    # Per-tool combined file (reset once at start)
    assetfinder_combined_file = os.path.join(dirs["subdomains"], "assetfinder_subdomains.txt")
    with open(assetfinder_combined_file, "w") as f:
        f.write("")

    # Master combined file (never overwrite)
    master_combined_file = os.path.join(dirs["subdomains"], "all_combined_subdomains.txt")

    for domain in seeds:
        # Use only the first part of the seed for raw filename
        seed_name = domain.split(".")[0]
        raw_file_path = os.path.join(dirs["raw_subdomains"], f"raw_assetfinder_{seed_name}.txt")

        # Reset raw file for this seed
        with open(raw_file_path, "w") as f:
            f.write("")

        # Run Assetfinder
        cmd = ["assetfinder", "-subs-only", domain]

        try:
            result = subprocess.run(cmd, capture_output=True, text=True, check=False)

            # Save raw output
            with open(raw_file_path, "a") as f:
                f.write(result.stdout + "\n")

            # Extract valid subdomains (strictly ending with the seed domain)
            found_subdomains = [
                line.strip() for line in result.stdout.splitlines()
                if SUBDOMAIN_EXTRACT_TOOL_REGEX.match(line.strip())
                and line.strip().endswith(f".{domain}")
            ]

            # Append to per-tool combined file
            with open(assetfinder_combined_file, "a") as f:
                for sub in found_subdomains:
                    f.write(sub + "\n")

            # Print results inline
            print(Style.BRIGHT + Fore.CYAN + f"\n[🌐] Subdomains for {domain}:" + Style.RESET_ALL)
            if found_subdomains:
                for sub in found_subdomains:
                    print("     " + sub)
                print(Style.BRIGHT + Fore.BLUE + f"\n[+] Total Subdomains: {len(found_subdomains)}" + Style.RESET_ALL)
            else:
                print(Style.BRIGHT + Fore.RED + f"\n[!] No subdomains found." + Style.RESET_ALL)

        except Exception as e:
            print(Style.BRIGHT + Fore.RED + f"\n[!] Assetfinder failed for {domain}: {e}" + Style.RESET_ALL)

    # After all seeds processed, append per-tool combined file into master combined file
    with open(assetfinder_combined_file, "r") as src, open(master_combined_file, "a") as dest:
        for line in src:
            dest.write(line)

    # Show updated master count
    with open(master_combined_file, "r") as f:
        all_lines = [line.strip() for line in f if line.strip() and not line.startswith("#")]
        total_count = len(all_lines)
        print(Style.BRIGHT + Fore.GREEN + f"\n[⭐] Master Combined Subdomains file count: {total_count}" + Style.RESET_ALL)


# EXECUTE FIERCE FOR EACH SEED
def run_fierce(seeds, dirs):
    print_tagline("Executing Fierce")

    # Per-tool combined file (reset once at start)
    fierce_combined_file = os.path.join(dirs["subdomains"], "fierce_subdomains.txt")
    with open(fierce_combined_file, "w") as f:
        f.write("")

    # Master combined file (never overwrite)
    master_combined_file = os.path.join(dirs["subdomains"], "all_combined_subdomains.txt")

    for domain in seeds:
        # Raw output file per seed
        raw_file_path = os.path.join(dirs["raw_subdomains"], f"{domain}_fierce_subdomains.txt")

        # Reset raw file for this seed
        with open(raw_file_path, "w") as f:
            f.write("")

        # Run Fierce
        cmd = ["fierce", "--domain", domain]

        try:
            result = subprocess.run(cmd, capture_output=True, text=True, check=False)

            # Save raw output
            with open(raw_file_path, "a") as f:
                f.write(result.stdout + "\n")

            # Extract valid subdomains (strictly ending with the seed domain)
            found_subdomains = [
                line.strip() for line in result.stdout.splitlines()
                if SUBDOMAIN_EXTRACT_TOOL_REGEX.match(line.strip())
                and line.strip().endswith(f".{domain}")
            ]

            # Append to per-tool combined file
            with open(fierce_combined_file, "a") as f:
                for sub in found_subdomains:
                    f.write(sub + "\n")

            # Append to master combined file
            with open(master_combined_file, "a") as f:
                for sub in found_subdomains:
                    f.write(sub + "\n")

            # Print results inline
            print(Style.BRIGHT + Fore.CYAN + f"\n[🌐] Subdomains for {domain}:" + Style.RESET_ALL)
            if found_subdomains:
                for sub in found_subdomains:
                    print("     " + sub)
                print(Style.BRIGHT + Fore.BLUE + f"\n[+] Total Subdomains: {len(found_subdomains)}" + Style.RESET_ALL)
            else:
                print(Style.BRIGHT + Fore.RED + f"\n[!] No subdomains found." + Style.RESET_ALL)

        except Exception as e:
            print(Style.BRIGHT + Fore.RED + f"\n[!] Fierce failed for {domain}: {e}" + Style.RESET_ALL)

    # Show updated master count
    with open(master_combined_file, "r") as f:
        all_lines = [line.strip() for line in f if line.strip() and not line.startswith("#")]
        total_count = len(all_lines)
        print(Style.BRIGHT + Fore.GREEN + f"\n[⭐] Master Combined Subdomains file count: {total_count}" + Style.RESET_ALL)



# EXECUTE AMASS PASSIVE FOR EACH SEED
def run_amass_passive(seeds, dirs):
    print_tagline("Executing Amass Passive")

    # Per-tool combined file (reset once at start)
    amass_combined_file = os.path.join(dirs["subdomains"], "amass_passive.txt")
    open(amass_combined_file, "w").close()

    # Master combined file (never overwrite)
    master_combined_file = os.path.join(dirs["subdomains"], "all_combined_subdomains.txt")

    # IPs and CIDRs files (reset once at start)
    ips_file   = os.path.join(dirs["IP"], "IPs.txt")
    cidrs_file = os.path.join(dirs["IP"], "CIDRs.txt")
    open(ips_file, "w").close()
    open(cidrs_file, "w").close()

    # Regex for CIDR and IPs
    cidr_regex = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}/\d{1,2}\b")
    ip_regex   = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")

    for domain in seeds:
        raw_file_path = os.path.join(dirs["raw_subdomains"], f"raw_amass_passive_{domain}.txt")
        open(raw_file_path, "w").close()

        cmd = ["amass", "enum", "-passive", "-d", domain, "-timeout", "5"]

        try:
            result = subprocess.run(cmd, capture_output=True, text=True, check=False)

            # Save raw output
            with open(raw_file_path, "a") as f:
                f.write(result.stdout + "\n")

            found_subdomains = []
            found_ips = []
            found_cidrs = []

            for line in result.stdout.splitlines():
                line = line.strip()
                if not line or "-->" not in line:
                    continue

                # Split on arrow
                parts = line.split("-->")
                left = parts[0].strip()

                # Extract FQDNs
                if "(FQDN)" in left:
                    fqdn = left.replace("(FQDN)", "").strip()
                    if fqdn.endswith(f".{domain}"):
                        found_subdomains.append(fqdn)

                # Extract CIDRs
                cidrs = cidr_regex.findall(line)
                found_cidrs.extend(cidrs)

                # Extract IPs
                ips = ip_regex.findall(line)
                found_ips.extend(ips)

            # Append subdomains
            with open(amass_combined_file, "a") as f:
                for sub in found_subdomains:
                    f.write(sub + "\n")
            with open(master_combined_file, "a") as f:
                for sub in found_subdomains:
                    f.write(sub + "\n")

            # Append IPs
            with open(ips_file, "a") as f:
                for ip in found_ips:
                    f.write(ip + "\n")

            # Append CIDRs
            with open(cidrs_file, "a") as f:
                for cidr in found_cidrs:
                    f.write(cidr + "\n")

            # Print results
            print(Style.BRIGHT + Fore.CYAN + f"\n[🌐] Subdomains for {domain}:" + Style.RESET_ALL)
            if found_subdomains:
                for sub in found_subdomains:
                    print("     " + sub)
                print(Style.BRIGHT + Fore.BLUE + f"\n[+] Total Subdomains: {len(found_subdomains)}" + Style.RESET_ALL)
            else:
                print(Style.BRIGHT + Fore.RED + f"\n[!] No subdomains found." + Style.RESET_ALL)

            if found_ips:
                print(Style.BRIGHT + Fore.BLUE + f"[+] IPs collected: {len(found_ips)}" + Style.RESET_ALL)
            if found_cidrs:
                print(Style.BRIGHT + Fore.BLUE + f"[+] CIDRs collected: {len(found_cidrs)}" + Style.RESET_ALL)

        except Exception as e:
            print(Style.BRIGHT + Fore.RED + f"\n[!] Amass Passive failed for {domain}: {e}" + Style.RESET_ALL)

    # Show updated master count
    with open(master_combined_file, "r") as f:
        all_lines = [line.strip() for line in f if line.strip() and not line.startswith("#")]
        total_count = len(all_lines)
        print(Style.BRIGHT + Fore.GREEN + f"\n[⭐] Master Combined Subdomains file count: {total_count}" + Style.RESET_ALL)



# EXECUTE AMASS ACTIVE FOR EACH SEED
def run_amass_active(seeds, dirs):
    print_tagline("Executing Amass Active")

    # Per-tool combined file (reset once at start)
    amass_combined_file = os.path.join(dirs["subdomains"], "amass_active.txt")
    open(amass_combined_file, "w").close()

    # Master combined file (never overwrite)
    master_combined_file = os.path.join(dirs["subdomains"], "all_combined_subdomains.txt")

    # IPs and CIDRs files (reset once at start)
    ips_file   = os.path.join(dirs["IP"], "IPs.txt")
    cidrs_file = os.path.join(dirs["IP"], "CIDRs.txt")
    open(ips_file, "w").close()
    open(cidrs_file, "w").close()

    # Regex for CIDR and IPs
    cidr_regex = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}/\d{1,2}\b")
    ip_regex   = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")

    for domain in seeds:
        raw_file_path = os.path.join(dirs["raw_subdomains"], f"raw_amass_active_{domain}.txt")
        open(raw_file_path, "w").close()

        cmd = ["amass", "enum", "-active", "-d", domain, "-timeout", "3"]

        try:
            result = subprocess.run(cmd, capture_output=True, text=True, check=False)

            # Save raw output
            with open(raw_file_path, "a") as f:
                f.write(result.stdout + "\n")

            found_subdomains = []
            found_ips = []
            found_cidrs = []

            for line in result.stdout.splitlines():
                line = line.strip()
                if not line or "-->" not in line:
                    continue

                # Split on arrow
                parts = line.split("-->")
                left = parts[0].strip()

                # Extract FQDNs
                if "(FQDN)" in left:
                    fqdn = left.replace("(FQDN)", "").strip()
                    if fqdn.endswith(f".{domain}"):
                        found_subdomains.append(fqdn)

                # Extract CIDRs
                cidrs = cidr_regex.findall(line)
                found_cidrs.extend(cidrs)

                # Extract IPs
                ips = ip_regex.findall(line)
                found_ips.extend(ips)

            # Append subdomains
            with open(amass_combined_file, "a") as f:
                for sub in found_subdomains:
                    f.write(sub + "\n")
            with open(master_combined_file, "a") as f:
                for sub in found_subdomains:
                    f.write(sub + "\n")

            # Append IPs
            with open(ips_file, "a") as f:
                for ip in found_ips:
                    f.write(ip + "\n")

            # Append CIDRs
            with open(cidrs_file, "a") as f:
                for cidr in found_cidrs:
                    f.write(cidr + "\n")

            # Print results
            print(Style.BRIGHT + Fore.CYAN + f"\n[🌐] Active Subdomains for {domain}:" + Style.RESET_ALL)
            if found_subdomains:
                for sub in found_subdomains:
                    print("     " + sub)
                print(Style.BRIGHT + Fore.BLUE + f"\n[+] Total Active Subdomains: {len(found_subdomains)}" + Style.RESET_ALL)
            else:
                print(Style.BRIGHT + Fore.RED + f"\n[!] No active subdomains found." + Style.RESET_ALL)

            if found_ips:
                print(Style.BRIGHT + Fore.BLUE + f"[+] IPs collected: {len(found_ips)}" + Style.RESET_ALL)
            if found_cidrs:
                print(Style.BRIGHT + Fore.BLUE + f"[+] CIDRs collected: {len(found_cidrs)}" + Style.RESET_ALL)

        except Exception as e:
            print(Style.BRIGHT + Fore.RED + f"\n[!] Amass Active failed for {domain}: {e}" + Style.RESET_ALL)

    # Show updated master count
    with open(master_combined_file, "r") as f:
        all_lines = [line.strip() for line in f if line.strip() and not line.startswith("#")]
        total_count = len(all_lines)
        print(Style.BRIGHT + Fore.GREEN + f"\n[⭐] Master Combined Subdomains file count: {total_count}" + Style.RESET_ALL)



# EXECUTE AMASS BRUTE FOR EACH SEED
def run_amass_brute(seeds, dirs, jhaddix_brute_wordlist):
    print_tagline("Executing Amass Brute")

    # Per-tool combined file (reset once at start)
    amass_combined_file = os.path.join(dirs["subdomains"], "amass_brute.txt")
    open(amass_combined_file, "w").close()

    # Master combined file (never overwrite)
    master_combined_file = os.path.join(dirs["subdomains"], "all_combined_subdomains.txt")

    # IPs and CIDRs files (reset once at start)
    ips_file   = os.path.join(dirs["IP"], "IPs.txt")
    cidrs_file = os.path.join(dirs["IP"], "CIDRs.txt")
    open(ips_file, "w").close()
    open(cidrs_file, "w").close()

    # Regex for CIDR and IPs
    cidr_regex = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}/\d{1,2}\b")
    ip_regex   = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")

    for domain in seeds:
        raw_file_path = os.path.join(dirs["raw_subdomains"], f"raw_amass_brute_{domain}.txt")
        open(raw_file_path, "w").close()

        cmd = ["amass", "enum", "-brute", "-d", domain, "-w", jhaddix_brute_wordlist, "-timeout", "2"]

        try:
            result = subprocess.run(cmd, capture_output=True, text=True, check=False)

            # Save raw output
            with open(raw_file_path, "a") as f:
                f.write(result.stdout + "\n")

            found_subdomains = []
            found_ips = []
            found_cidrs = []

            for line in result.stdout.splitlines():
                line = line.strip()
                if not line or "-->" not in line:
                    continue

                # Split on arrow
                parts = line.split("-->")
                left = parts[0].strip()

                # Extract FQDNs
                if "(FQDN)" in left:
                    fqdn = left.replace("(FQDN)", "").strip()
                    if fqdn.endswith(f".{domain}"):
                        found_subdomains.append(fqdn)

                # Extract CIDRs
                cidrs = cidr_regex.findall(line)
                found_cidrs.extend(cidrs)

                # Extract IPs
                ips = ip_regex.findall(line)
                found_ips.extend(ips)

            # Append subdomains
            with open(amass_combined_file, "a") as f:
                for sub in found_subdomains:
                    f.write(sub + "\n")
            with open(master_combined_file, "a") as f:
                for sub in found_subdomains:
                    f.write(sub + "\n")

            # Append IPs
            with open(ips_file, "a") as f:
                for ip in found_ips:
                    f.write(ip + "\n")

            # Append CIDRs
            with open(cidrs_file, "a") as f:
                for cidr in found_cidrs:
                    f.write(cidr + "\n")

            # Print results
            print(Style.BRIGHT + Fore.CYAN + f"\n[🌐] Brute Subdomains for {domain}:" + Style.RESET_ALL)
            if found_subdomains:
                for sub in found_subdomains:
                    print("     " + sub)
                print(Style.BRIGHT + Fore.BLUE + f"\n[+] Total Brute Subdomains: {len(found_subdomains)}" + Style.RESET_ALL)
            else:
                print(Style.BRIGHT + Fore.RED + f"\n[!] No brute subdomains found." + Style.RESET_ALL)

            if found_ips:
                print(Style.BRIGHT + Fore.BLUE + f"[+] IPs collected: {len(found_ips)}" + Style.RESET_ALL)
            if found_cidrs:
                print(Style.BRIGHT + Fore.BLUE + f"[+] CIDRs collected: {len(found_cidrs)}" + Style.RESET_ALL)

        except Exception as e:
            print(Style.BRIGHT + Fore.RED + f"\n[!] Amass Brute failed for {domain}: {e}" + Style.RESET_ALL)

    # Show updated master count
    with open(master_combined_file, "r") as f:
        all_lines = [line.strip() for line in f if line.strip() and not line.startswith("#")]
        total_count = len(all_lines)
        print(Style.BRIGHT + Fore.GREEN + f"\n[⭐] Master Combined Subdomains file count: {total_count}" + Style.RESET_ALL)



# Helper function to resolve a domain to its IP (For Virtual Subdomain enumeration)
def resolve_ip(domain):
    try:
        return socket.gethostbyname(domain)
    except Exception as e:
        print(f"[!] Could not resolve IP for {domain}: {e}")
        return None



# EXECUTE FFUF VIRTUAL SUBDOMAIN ENUMERATION FOR EACH SEED
def run_ffuf_vsubdomains(seeds, dirs, jhaddix_brute_wordlist):
    print_tagline("Executing FFUF for Virtual Subdomains")

    ffuf_combined_file = os.path.join(dirs["subdomains"], "ffuf_vsubdomains.txt")
    with open(ffuf_combined_file, "w") as f:
        f.write("")

    master_combined_file = os.path.join(dirs["subdomains"], "all_combined_subdomains.txt")

    for domain in seeds:
        ip = resolve_ip(domain)
        if not ip:
            print(Style.BRIGHT + Fore.RED + f"\n[!] Could not resolve IP for {domain}" + Style.RESET_ALL)
            continue

        raw_file_path = os.path.join(dirs["raw_subdomains"], f"raw_ffuf_vsubdomains_{domain}.txt")
        with open(raw_file_path, "w") as f:
            f.write("")

        # FFUF command fuzzing Host header
        cmd = [
            "ffuf",
            "-u", f"http://{ip}/",
            "-H", f"Host: FUZZ.{domain}",
            "-w", jhaddix_brute_wordlist,
            "-o", raw_file_path,
            "-t", "50",                     # concurrency: 50 threads
            "-timeout", "5"                 # per-request timeout: 5 seconds
            "-of", "json"
        ]

        try:
            result = subprocess.run(cmd, capture_output=True, text=True, check=False)

            # Parse JSON output
            found_subdomains = []
            try:
                with open(raw_file_path, "r") as f:
                    data = json.load(f)
                    for entry in data.get("results", []):
                        host = entry.get("input", {}).get("FUZZ")
                        if host:
                            found_subdomains.append(f"{host}.{domain}")
            except Exception:
                pass

            # Append results
            with open(ffuf_combined_file, "a") as f:
                for sub in found_subdomains:
                    f.write(sub + "\n")

            with open(master_combined_file, "a") as f:
                for sub in found_subdomains:
                    f.write(sub + "\n")

            # Print results
            print(Style.BRIGHT + Fore.CYAN + f"\n[🌐] Virtual Subdomains for {domain}:" + Style.RESET_ALL)
            if found_subdomains:
                for sub in found_subdomains:
                    print("     " + sub)
                print(Style.BRIGHT + Fore.BLUE + f"\n[+] Total Virtual Subdomains: {len(found_subdomains)}" + Style.RESET_ALL)
            else:
                print(Style.BRIGHT + Fore.RED + f"\n[!] No virtual subdomains found." + Style.RESET_ALL)

        except Exception as e:
            print(Style.BRIGHT + Fore.RED + f"\n[!] FFUF failed for {domain}: {e}" + Style.RESET_ALL)

    # Show updated master count
    with open(master_combined_file, "r") as f:
        all_lines = [line.strip() for line in f if line.strip() and not line.startswith("#")]
        total_count = len(all_lines)
        print(Style.BRIGHT + Fore.GREEN + f"\n[⭐] Master Combined Subdomains file count: {total_count}" + Style.RESET_ALL)



# Organizing subdomains uniquely and remove unwanted subdomains, resolving live subdomains using DNSX, Hunting takeover, and Resolving IPs
def organize_and_resolve_subdomains(seeds, dirs):
    print_tagline("Now, Organizing subdomains uniquely, resolving live subdomains, hunting takeover, and resolving IPs")

    final_dir = os.path.join(dirs["subdomains"], "final_subdomains")
    os.makedirs(final_dir, exist_ok=True)

    # Step 1: Organize unique subdomains and filtering subdomains to remove unwanted subdomains
    combined_file = os.path.join(dirs["subdomains"], "all_combined_subdomains.txt")
    unique_file   = os.path.join(final_dir, "all_combined_subdomains_unique.txt")

    with open(combined_file, "r") as f:
        raw_subs = set(line.strip() for line in f if line.strip())

    subs = []
    for sub in raw_subs:
        # Reject wildcards and trailing dots
        if sub.startswith("*"):
            continue
        if sub.endswith("."):
            continue
        # Reject invalid format
        if not SUBDOMAIN_EXTRACT_TOOL_REGEX.match(sub):
            continue
        # Must end with one of the seed domains
        if any(sub.endswith(seed) for seed in seeds):
            subs.append(sub)

    subs = sorted(set(subs))

    with open(unique_file, "w") as f:
        for sub in subs:
            f.write(sub + "\n")

    print(Style.BRIGHT + Fore.YELLOW + f"\n[●] Total Unique Valid Subdomains: {len(subs)}" + Style.RESET_ALL)

    # Step 2: Resolve live subdomains with dnsx
    resolved_file = os.path.join(final_dir, "dnsx_resolved_unique_subdomains.txt")
    cmd_dnsx = [
        "dnsx", "-l", unique_file, "-silent",
        "-r", "1.1.1.1,8.8.8.8",
        "-o", resolved_file
    ]
    subprocess.run(cmd_dnsx, check=False)

    print(Style.BRIGHT + Fore.GREEN + f"\n[+] Resolved subdomains saved to: {resolved_file}" + Style.RESET_ALL)

    # Step 3: Run subjack for takeover detection
    takeover_file = os.path.join(final_dir, "subjack_subdomain_takeover_output.txt")
    cmd_subjack = [
        "subjack", "-w", resolved_file,
        "-t", "100", "-timeout", "30", "-ssl",
        "-c", "/usr/share/subjack/fingerprints.json",  # adjust path if needed
        "-o", takeover_file
    ]
    subprocess.run(cmd_subjack, check=False)

    print(Style.BRIGHT + Fore.GREEN + f"\n[+] Subdomain takeover results saved to: {takeover_file}" + Style.RESET_ALL)

    # Step 4: Resolve subdomains into IPs
    ip_file = os.path.join(final_dir, "resolved_ips.txt")
    cmd_host = f"cat {resolved_file} | xargs -I {{}} dig +short {{}} >> {ip_file}"
    subprocess.run(cmd_host, shell=True, check=False)

    print(Style.BRIGHT + Fore.GREEN + f"\n[+] Resolved IPs saved to: {ip_file}" + Style.RESET_ALL)

    return unique_file, resolved_file, takeover_file, ip_file



# After collecting IPs and CIDRs from Amass, we need to organize them uniquely and store in a new file
def organize_ips_cidrs(dirs):
    print_tagline("Now, Organizing IPs and CIDRs")

    final_ip_dir = os.path.join(dirs["IP"], "final_ip_cidr")
    os.makedirs(final_ip_dir, exist_ok=True)

    temp_file  = os.path.join(final_ip_dir, "unique_ips_cidrs_temp.txt")
    final_file = os.path.join(final_ip_dir, "unique_ips_cidrs_final.txt")

    # Collect all entries from files inside /IP
    all_entries = []
    for fname in os.listdir(dirs["IP"]):
        path = os.path.join(dirs["IP"], fname)
        if os.path.isfile(path):
            with open(path, "r") as f:
                all_entries.extend(line.strip() for line in f if line.strip())

    # Write everything into a temporary file
    with open(temp_file, "w") as f:
        for entry in all_entries:
            f.write(entry + "\n")

    # Deduplicate and sort
    unique_entries = sorted(set(all_entries))

    # Save final clean list
    with open(final_file, "w") as f:
        for entry in unique_entries:
            f.write(entry + "\n")

    print(Style.BRIGHT + Fore.GREEN +
          f"\n[+] Final Count for Unique IPs and CIDRs (merged): {len(unique_entries)}" +
          Style.RESET_ALL)
    print(Style.BRIGHT + Fore.GREEN +
          f"\n[+] Unique IPs and CIDRs saved to: {final_file}" +
          Style.RESET_ALL)

    return final_file



# Finally, check which of the resolved unique subdomains have web services running using httpx
def check_web_protocols(resolved_file, dirs):
    print_tagline("Now, checking web (http/https) protocol on unique subdomains and saving results into libre calc")

    httpx_file = os.path.join(dirs["subdomains"], "final_subdomains", "httpx_unique_subdomains.txt")
    csv_file = os.path.join(dirs["subdomains"], "final_subdomains", "httpx_unique_subdomains_output.csv")

    cmd = f"cat {resolved_file} | httpx -favicon -title -server -tech-detect -method -ip -probe -cdn -status-code -r 1.1.1.1,8.8.8.8 -fr -retries 100 -timeout 20 -delay 2s | tee {httpx_file}"

    subprocess.run(cmd, shell=True, check=False)

    # Count unique lines in the output file
    if os.path.exists(httpx_file):
        with open(httpx_file, "r") as f:
            lines = [line.strip() for line in f if line.strip()]
            unique_count = len(set(lines))
            print(Style.BRIGHT + Fore.YELLOW +
                  f"\n[●] Unique subdomains which responded to HTTP/HTTPS via HTTPX: {unique_count}" +
                  Style.RESET_ALL)

        # --- NEW PART: Save CSV version ---
        csv_file = os.path.join(dirs["subdomains"], "final_subdomains", "httpx_unique_subdomains_output.csv")
        with open(csv_file, "w", newline="") as f_csv:
            writer = csv.writer(f_csv)
            for line in lines:
                # Split each line on whitespace into columns
                writer.writerow(line.split())

    print(Style.BRIGHT + Fore.GREEN + f"\n[+] HTTPX results saved to: {httpx_file}" + Style.RESET_ALL)
    print(Style.BRIGHT + Fore.GREEN + f"\n[+] CSV results saved to: {csv_file}" + Style.RESET_ALL)

    return httpx_file, csv_file



# Gather Screenshots using Gowitness
def run_gowitness_screenshots(dirs):
    print_tagline("Now, capturing screenshots with Gowitness")

    # Input file: httpx output (contains URLs + metadata)
    httpx_file = os.path.join(dirs["subdomains"], "final_subdomains", "httpx_unique_subdomains.txt")

    # Output directory for gowitness
    gowitness_dir = os.path.join("project", "gowitness_screenshots")
    os.makedirs(gowitness_dir, exist_ok=True)

    # Cleaned file: only URLs (http:// or https://)
    screenshots_input = os.path.join(gowitness_dir, "httpx_unique_subdomains_screenshots.txt")

    urls = []
    if os.path.exists(httpx_file):
        with open(httpx_file, "r") as f:
            for line in f:
                line = line.strip()
                if line.startswith("http://") or line.startswith("https://"):
                    url = line.split()[0]  # take only the first token
                    urls.append(url)

    # Write cleaned URLs to new file under gowitness_screenshots
    with open(screenshots_input, "w") as f:
        for url in sorted(set(urls)):
            f.write(url + "\n")

    print(Style.BRIGHT + Fore.WHITE +
          f"\n[●] Prepared {len(urls)} URLs for Gowitness screenshots" + Style.RESET_ALL)

    # Command to run gowitness with error logging
    cmd_gowitness = [
        "gowitness", "scan", "file",
        "-f", screenshots_input,
        "--save-content",
        "--write-screenshots",
        "--screenshot-fullpage",
        "--log-scan-errors",
        "--db", os.path.join(gowitness_dir, "gowitness.db")
    ]

    subprocess.run(cmd_gowitness, check=False)

    print(Style.BRIGHT + Fore.GREEN +
          f"\n[+] Gowitness screenshots saved under: {gowitness_dir}" +
          Style.RESET_ALL)

    return gowitness_dir



# Run Nuclei Scan for Unque Subdomain file probed with httpx.
def run_nuclei_scan(dirs):
    print_tagline("Now, running Nuclei scan on live HTTP/HTTPS subdomains")

    # Put nuclei_scan directly under project/
    nuclei_dir = os.path.join("project", "nuclei_scan")
    os.makedirs(nuclei_dir, exist_ok=True)

    nuclei_file = os.path.join(nuclei_dir, "nuclei_results.txt")

    httpx_file = os.path.join(dirs["subdomains"], "final_subdomains", "httpx_unique_subdomains.txt")

    cmd_nuclei = [
        "nuclei", "-l", httpx_file,
        "-as", "severity critical,high,medium,low,info",
        "-rl", "20", "-c", "20",
        "-retries", "2", "-timeout", "10",
        "-stats", "-duc"
    ]

    # Run nuclei and tee output to file + console
    with open(nuclei_file, "w") as f_out:
        process = subprocess.Popen(cmd_nuclei, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        for line in process.stdout:
            sys.stdout.write(line)   # print live to console
            f_out.write(line)        # also save to file
        process.wait()

    print(Style.BRIGHT + Fore.GREEN + f"\n[+] Nuclei results saved to: {nuclei_file}" + Style.RESET_ALL)

    return nuclei_file



# Gather URLs - restrict to 5k urls for finite automation for all tools integrated.
def collect_urls(dirs, line_cap=100):
    print_tagline("Now, collecting URLs from multiple sources")

    # Directories
    urls_base   = os.path.join("project", "urls")
    wayback_dir = os.path.join(urls_base, "waybackurls_urls")
    gau_dir     = os.path.join(urls_base, "gau_urls")
    katana_dir  = os.path.join(urls_base, "katana_urls")
    hak_dir     = os.path.join(urls_base, "hakrawler_urls")
    arjun_dir   = os.path.join(urls_base, "arjun")

    for d in [wayback_dir, gau_dir, katana_dir, hak_dir, arjun_dir]:
        os.makedirs(d, exist_ok=True)

    seeds_file = os.path.join(dirs["subdomains"], "final_subdomains", "all_combined_subdomains_unique.txt")
    with open(seeds_file, "r") as f:
        seeds = [line.strip() for line in f if line.strip()]

    # Waybackurls per seed
    print(Style.BRIGHT + Fore.YELLOW + "\n[+] Waybackurls collecting URLs:" + Style.RESET_ALL)
    for seed in seeds:
        out_file = os.path.join(wayback_dir, f"waybackurls_{seed}.txt")
        cmd = f"echo {seed} | waybackurls | sort -u | head -n {line_cap} > {out_file}"
        subprocess.run(cmd, shell=True, check=False)

    # gau per seed
    print(Style.BRIGHT + Fore.YELLOW + "\n[+] GAU collecting URLs:" + Style.RESET_ALL)
    for seed in seeds:
        out_file = os.path.join(gau_dir, f"gau_{seed}.txt")
        cmd = f"gau --subs {seed} | sort -u | head -n {line_cap} > {out_file}"
        subprocess.run(cmd, shell=True, check=False)

    # katana (use head to cap results)
    print(Style.BRIGHT + Fore.YELLOW + "\n[+] Katana collecting URLs:" + Style.RESET_ALL)
    httpx_file = os.path.join(dirs["subdomains"], "final_subdomains", "httpx_unique_subdomains.txt")
    katana_out = os.path.join(katana_dir, "katana_urls.txt")
    cmd = f"katana -list {httpx_file} -timeout 5 | sort -u | head -n {line_cap} > {katana_out}"
    subprocess.run(cmd, shell=True, check=False)

    # hakrawler
    print(Style.BRIGHT + Fore.YELLOW + "\n[+] Hakrawler collecting URLs:" + Style.RESET_ALL)
    screenshots_file = os.path.join("project", "gowitness_screenshots", "httpx_unique_subdomains_screenshots.txt")
    hak_out = os.path.join(hak_dir, "hakrawler_urls.txt")
    cmd = f"cat {screenshots_file} | hakrawler -u -timeout 5 | sort -u | head -n {line_cap} > {hak_out}"
    subprocess.run(cmd, shell=True, check=False)

    # arjun (again, head to cap results)
    print(Style.BRIGHT + Fore.YELLOW + "\n[+] Arjun collecting URLs:" + Style.RESET_ALL)
    arjun_out = os.path.join(arjun_dir, "arjun_param_urls.txt")
    cmd = f"arjun -i {screenshots_file} -T 5 -d 2 --stable -c 250 | sort -u | head -n {line_cap} > {arjun_out}"
    subprocess.run(cmd, shell=True, check=False)

    # Merge all tool outputs into one file
    all_urls_file = os.path.join("project", "urls", "all_urls.txt")
    all_urls_unique_file = os.path.join("project", "urls", "all_urls_unique.txt")

    with open(all_urls_file, "w") as out:
        for path in [wayback_dir, gau_dir, katana_out, hak_out, arjun_out]:
            if os.path.isdir(path):
                for fname in os.listdir(path):
                    fpath = os.path.join(path, fname)
                    if os.path.isfile(fpath):
                        with open(fpath, "r") as f:
                            out.writelines(f.readlines())
            elif os.path.isfile(path):
                with open(path, "r") as f:
                    out.writelines(f.readlines())

    # Deduplicate and save unique URLs
    with open(all_urls_file, "r") as f:
        unique_urls = sorted(set(line.strip() for line in f if line.strip()))

    with open(all_urls_unique_file, "w") as f:
        for url in unique_urls:
            f.write(url + "\n")

    print(Style.BRIGHT + Fore.GREEN +
          f"\n[+] Total unique URLs collected: {len(unique_urls)}" +
          Style.RESET_ALL)

    return {
        "waybackurls": wayback_dir,
        "gau": gau_dir,
        "katana": katana_out,
        "hakrawler": hak_out,
        "arjun": arjun_out,
        "all_urls": all_urls_file,
        "all_urls_unique": all_urls_unique_file
    }



# Collect JavaScript files from multiple sources (waybackurls, gau, katana, urlfinder) - restrict to 5k urls for finite automation for all tools integrated.
def collect_js_files(dirs, line_cap=100):
    print_tagline("Now, extracting JavaScript files")

    js_dir = os.path.join("project", "js")
    os.makedirs(js_dir, exist_ok=True)

    screenshots_file = os.path.join("project", "gowitness_screenshots", "httpx_unique_subdomains_screenshots.txt")
    seeds_file       = os.path.join(dirs["subdomains"], "final_subdomains", "all_combined_subdomains_unique.txt")

    # Katana JS crawl
    print(Style.BRIGHT + Fore.YELLOW +
          f"\n[+] Katana collecting JS files: " +
          Style.RESET_ALL)
    print("\n")
    katana_js_file = os.path.join(js_dir, "katana_js_urls.txt")
    cmd = f"katana -list {screenshots_file} -jc -js-crawl -kf all -timeout 5 -o {katana_js_file}"
    subprocess.run(cmd, shell=True, check=False)

    # getJS
    print(Style.BRIGHT + Fore.YELLOW +
          f"\n[+] getJS collecting JS files: " +
          Style.RESET_ALL)
    print("\n")
    getjs_file = os.path.join(js_dir, "getjs_js_files.txt")
    cmd = f"cat {screenshots_file} | getJS | sort -u | head -n {line_cap} > {getjs_file}"
    subprocess.run(cmd, shell=True, check=False)

    # Extract JS from waybackurls/gau outputs
    print(Style.BRIGHT + Fore.YELLOW +
          f"\n[+] Filtering JS files from waybackurls and gau: " +
          Style.RESET_ALL)
    print("\n")
    def extract_js(src_dir, out_file):
        with open(out_file, "w") as out:
            seen = set()
            for fname in os.listdir(src_dir):
                path = os.path.join(src_dir, fname)
                if os.path.isfile(path):
                    with open(path, "r") as f:
                        for line in f:
                            if line.strip().endswith(".js"):
                                seen.add(line.strip())
            for url in sorted(list(seen))[:line_cap]:
                out.write(url + "\n")

    extract_js(os.path.join("project", "urls", "waybackurls_urls"), os.path.join(js_dir, "waybackurls_js.txt"))
    extract_js(os.path.join("project", "urls", "gau_urls"), os.path.join(js_dir, "gau_js.txt"))

    # URLFinder
    print(Style.BRIGHT + Fore.YELLOW +
          f"\n[+] URLFinder collecting JS files: " +
          Style.RESET_ALL)
    print("\n")
    urlfinder_js_file = os.path.join("project", "urls", "urlfinder", "urlfinder_js_files.txt")
    cmd = f"urlfinder -list {seeds_file} -timeout 15 | sort -u | head -n {line_cap} | tee {urlfinder_js_file}"
    subprocess.run(cmd, shell=True, check=False)

    # Filter Katana strictly for .js
    katana_filtered = os.path.join(js_dir, "katana_js_urls_filtered.txt")
    with open(katana_js_file, "r") as f_in, open(katana_filtered, "w") as f_out:
        seen = set()
        for line in f_in:
            if line.strip().endswith(".js"):
                seen.add(line.strip())
        for url in sorted(list(seen))[:line_cap]:
            f_out.write(url + "\n")

    # Combine all JS files uniquely
    final_js_file = os.path.join(js_dir, "final_js_collected.txt")
    combined = set()

    for path in [getjs_file, katana_filtered,
                 os.path.join(js_dir, "waybackurls_js.txt"),
                 os.path.join(js_dir, "gau_js.txt"),
                 urlfinder_js_file]:
        if os.path.exists(path):
            with open(path, "r") as f:
                for line in f:
                    if line.strip().endswith(".js"):
                        combined.add(line.strip())

    with open(final_js_file, "w") as f:
        for url in sorted(list(combined))[:line_cap]:
            f.write(url + "\n")

    print(Style.BRIGHT + Fore.GREEN +
          f"\n[+] Total JS files enumerated: {min(len(combined), line_cap)}" +
          Style.RESET_ALL)

    # Merge all JS outputs
    all_js_file = os.path.join("project", "js", "all_js.txt")
    all_js_unique_file = os.path.join("project", "js", "all_js_unique.txt")

    with open(all_js_file, "w") as out:
        for path in [getjs_file, katana_filtered,
                     os.path.join(js_dir, "waybackurls_js.txt"),
                     os.path.join(js_dir, "gau_js.txt"),
                     urlfinder_js_file]:
            if os.path.exists(path):
                with open(path, "r") as f:
                    out.writelines(f.readlines())

    # Deduplicate and save unique JS files
    with open(all_js_file, "r") as f:
        unique_js = sorted(set(line.strip() for line in f if line.strip()))

    with open(all_js_unique_file, "w") as f:
        for js in unique_js:
            f.write(js + "\n")

    print(Style.BRIGHT + Fore.GREEN +
          f"\n[+] Total unique JS files collected: {len(unique_js)}" +
          Style.RESET_ALL)

    # Download JS responses in parallel with httpx
    js_responses_file = os.path.join(js_dir, "js_responses.txt")
    cmd = f"httpx -l {all_js_unique_file} -mc 200,206,304 -silent -sr -c 50 -o {js_responses_file}"
    subprocess.run(cmd, shell=True, check=False)

    print(Style.BRIGHT + Fore.GREEN +
          f"\n[+] JS responses downloaded and saved to {js_responses_file}" +
          Style.RESET_ALL)

    return all_js_unique_file



# Main Call
def main():
    try:
        # Step 0: Get Banner
        banner()
        
        # Step 1: get target file
        target_file = get_target_file()

        # Step 2: parse seeds
        seeds = parse_seed_file(target_file)
        print("\n")
        print(Style.BRIGHT + Fore.RED + "[!]" + Style.RESET_ALL + " Initializing tools execution. This will take some time... have a break!")

        # Step 3: setup directories
        dirs = setup_directories()

        # Step 4: Run Subdomanizer to collect subdomains with each seed line by line
        #run_subdomainizer(seeds, dirs)

        # Reset master combined file at fresh start
        master_combined_file = os.path.join(dirs["subdomains"], "all_combined_subdomains.txt")
        with open(master_combined_file, "w") as f:
            f.write("")

        # Step 5: Run Sublister to collect subdomains with each seed line by line
        run_subscraper(seeds, dirs)

        # Step 5: Run Subfinder to collect subdomains with each seed line by line
        run_subfinder(seeds, dirs)

        # Step 6: Run Github-Subdomains to collect subdomains with each seed line by line
        run_github_subdomains(seeds, dirs)

        # Step 6: Run Shosubsgo to collect subdomains with each seed line by line
        run_shosubsgo(seeds, dirs)

        # Step 7: Run crt.sh to collect subdomains with each seed line by line
        run_crtsh(seeds, dirs)

        # Step 8: Run Final Recon to collect subdomains with each seed line by line
        run_finalrecon(seeds, dirs)

        # Step 9: Run Assetfinder to collect subdomains with each seed line by line
        run_assetfinder(seeds, dirs)

        # Step 10: Run Fierce to collect subdomains with each seed line by line
        run_fierce(seeds, dirs)

        # Step 11: Run Amass to collect Active subdomains with each seed line by line
        run_amass_passive(seeds, dirs)

        # Step 12: Run Amass to collect Active subdomains with each seed line by line
        run_amass_active(seeds, dirs)

        # Step 13: Run Amass to collect Brute subdomains with each seed line by line
        run_amass_brute(seeds, dirs, jhaddix_brute_wordlist)

        # Step 14: Run FFUF to collect Virtual subdomains with each seed line by line
        run_ffuf_vsubdomains(seeds, dirs, jhaddix_brute_wordlist)

        # Step 15: Organize unique subdomains, resolve live subdomains using DNSX, check for takeover using Subjack, and resolve IPs
        unique_file, resolved_file, takeover_file, ip_file = organize_and_resolve_subdomains(seeds, dirs)

        # Step 17: Check which of the resolved unique subdomains have web services running using httpx
        httpx_txt, httpx_csv = check_web_protocols(resolved_file, dirs)

        # Step 18: Organize unique IPs and CIDRs collected from Amass and store in a new file
        organize_ips_cidrs(dirs)

        # Step 19: Run Gowitness to gather screenshots
        gowitness_ss = run_gowitness_screenshots(dirs)

        # Step 20: Run Nuclei scan on unique subdomains probed with httpx
        nuclei_output = run_nuclei_scan(dirs)

        # Step 21: Gather URLs from multiple sources (waybackurls, gau, katana, hakrawler, arjun)
        url_results = collect_urls(dirs)      # returns a dictionary of directories for each tool's output

        # Step 22: Gather JS files
        final_js_file = collect_js_files(dirs)

    except KeyboardInterrupt:
        # Graceful exit instead of traceback
        print("\n")
        print("\n")
        print(Style.BRIGHT + Fore.RED + "\n[-] " + Style.RESET_ALL + Style.BRIGHT + "Exiting.. 🤖 Shutting down the script!")
        sys.exit(0)



# MAIN EXECUTION
if __name__ == "__main__":
    main()

