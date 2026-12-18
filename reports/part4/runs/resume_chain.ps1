# Finish the Part 4 batches in their own window, so the runs survive the Claude app closing.
# Each batch resumes where it stopped. Run from the NetLab folder.
Set-Location (Join-Path $PSScriptRoot "..\..\..")
$log = "reports\part4\runs\chain_console.log"
foreach ($a in @("lean --run 2", "baseline --fail-tool explain_prediction --cases-subset diagnostic")) {
    "=== $a  $(Get-Date -Format s)" | Out-File $log -Append -Encoding utf8
    & .venv\Scripts\python.exe src\run_eval.py $a.Split(" ") 2>&1 | Out-File $log -Append -Encoding utf8
}
"CHAIN DONE $(Get-Date -Format s)" | Out-File $log -Append -Encoding utf8
