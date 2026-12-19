# Multi-run evaluation and CPU benchmark script for Zeek, Suricata, and Snort 3
param (
    [string]$PcapDir = "pcaps",
    [string]$LogDir = "logs",
    [int]$Runs = 5
)

$pcapFiles = Get-ChildItem -Path $PcapDir -Filter "*.pcap"
if ($pcapFiles.Count -eq 0) {
    Write-Host "No .pcap files found in '$PcapDir'."
    exit 1
}

function Parse-BenchmarkTime {
    param ([object[]]$OutputLines)
    $text = ($OutputLines | Out-String)
    if ($text -match "BENCHMARK_TIME:([0-9\.]+):([0-9\.]+):([0-9\.]+)") {
        $real = [double]$Matches[1]
        $user = [double]$Matches[2]
        $sys  = [double]$Matches[3]
        return [PSCustomObject]@{
            Real = $real
            User = $user
            Sys  = $sys
            Cpu  = [math]::Round($user + $sys, 6)
        }
    }
    return $null
}

New-Item -ItemType Directory -Force -Path $LogDir | Out-Null
$results = @()

foreach ($file in $pcapFiles) {
    $name = $file.BaseName
    $pcapName = $file.Name

    Write-Host "============================================================"
    Write-Host "Evaluating PCAP: $pcapName ($Runs runs per tool)"
    Write-Host "============================================================"

    $pcapLogRoot    = "$LogDir/$name"
    $zeekLogDir     = "$pcapLogRoot/zeek"
    $suricataLogDir = "$pcapLogRoot/suricata"
    $snortLogDir    = "$pcapLogRoot/snort3"

    for ($r = 1; $r -le $Runs; $r++) {
        if (Test-Path $pcapLogRoot) {
            Remove-Item -Path $pcapLogRoot -Recurse -Force
        }
        New-Item -ItemType Directory -Force -Path $zeekLogDir, $suricataLogDir, $snortLogDir | Out-Null

        # --- 1. Zeek ---
                $zeekCmd = "TIMEFORMAT='BENCHMARK_TIME:%R:%U:%S'; time zeek -C -r '/work/$PcapDir/$pcapName'"
                $outZeek = docker run --rm -v "${PWD}:/work" -w "/work/$zeekLogDir" zeek/zeek:latest `
                    bash -c $zeekCmd 2>&1
                $tZeek = Parse-BenchmarkTime $outZeek
                if ($tZeek) {
                    $results += [PSCustomObject]@{
                        pcap = $pcapName; tool = "Zeek"; run = $r
                        real_s = $tZeek.Real; user_s = $tZeek.User; sys_s = $tZeek.Sys; cpu_s = $tZeek.Cpu
                    }
                }

                # --- 2. Suricata ---
                $suricataCmd = "TIMEFORMAT='BENCHMARK_TIME:%R:%U:%S'; time suricata -k none -r '/work/$PcapDir/$pcapName' -S /work/rules/suricata_dns.rules -l '/work/$suricataLogDir'"
                $outSuricata = docker run --rm -v "${PWD}:/work" --entrypoint bash jasonish/suricata:latest `
                    -c $suricataCmd 2>&1
                $tSuricata = Parse-BenchmarkTime $outSuricata
                if ($tSuricata) {
                    $results += [PSCustomObject]@{
                        pcap = $pcapName; tool = "Suricata"; run = $r
                        real_s = $tSuricata.Real; user_s = $tSuricata.User; sys_s = $tSuricata.Sys; cpu_s = $tSuricata.Cpu
                    }
                }

                # --- 3. Snort 3 ---
                $snortCmd = "TIMEFORMAT='BENCHMARK_TIME:%R:%U:%S'; time /home/snorty/snort3/bin/snort -k none -r '/work/$PcapDir/$pcapName' -R /work/rules/snort3_dns.rules -A alert_fast -q > '/work/$snortLogDir/alert_fast.txt'"
                $outSnort = docker run --rm -v "${PWD}:/work" --entrypoint bash ciscotalos/snort3:latest `
                    -c $snortCmd 2>&1
                $tSnort = Parse-BenchmarkTime $outSnort
                if ($tSnort) {
                    $results += [PSCustomObject]@{
                        pcap = $pcapName; tool = "Snort 3"; run = $r
                        real_s = $tSnort.Real; user_s = $tSnort.User; sys_s = $tSnort.Sys; cpu_s = $tSnort.Cpu
                    }
                }

        Write-Host "  Run $r/$Runs complete."
    }

    # Run Python heuristic detector and print alert counts from the final run
    $dnsLogPath = "$zeekLogDir/dns.log"
    if (Test-Path $dnsLogPath) {
        python scripts/zeek_detector.py $dnsLogPath
    }

    $suricataAlerts = if (Test-Path "$suricataLogDir/fast.log") { (Get-Content "$suricataLogDir/fast.log" | Measure-Object -Line).Lines } else { 0 }
    $snortAlerts    = if (Test-Path "$snortLogDir/alert_fast.txt") { (Get-Content "$snortLogDir/alert_fast.txt" | Measure-Object -Line).Lines } else { 0 }
    Write-Host "Suricata alerts: $suricataAlerts | Snort 3 alerts: $snortAlerts`n"
}

$csvPath = "$LogDir/benchmark_runs.csv"
$results | Export-Csv -Path $csvPath -NoTypeInformation -Encoding UTF8
Write-Host "Benchmark data saved to '$csvPath'."
