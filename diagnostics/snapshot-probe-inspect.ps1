$ErrorActionPreference = 'Stop'
$root = 'C:\WinBranchProbe'
$registry = 'HKLM:\SOFTWARE\WinBranchProbe'
$baselinePath = Join-Path $root 'baseline.txt'
$branchPath = Join-Path $root 'branch.txt'
$properties = Get-ItemProperty -LiteralPath $registry -ErrorAction SilentlyContinue
[pscustomobject]@{
    baseline_exists = Test-Path -LiteralPath $baselinePath
    baseline_id = if (Test-Path -LiteralPath $baselinePath) { (Get-Content -LiteralPath $baselinePath -Raw).Trim() } else { $null }
    baseline_sha256 = if (Test-Path -LiteralPath $baselinePath) { (Get-FileHash -LiteralPath $baselinePath -Algorithm SHA256).Hash } else { $null }
    branch_file = if (Test-Path -LiteralPath $branchPath) { (Get-Content -LiteralPath $branchPath -Raw).Trim() } else { $null }
    branch_a_only = Test-Path -LiteralPath (Join-Path $root 'Branch-A\only-here.txt')
    branch_b_only = Test-Path -LiteralPath (Join-Path $root 'Branch-B\only-here.txt')
    clone_target_only = Test-Path -LiteralPath (Join-Path $root 'CloneTarget\only-here.txt')
    registry_baseline_id = if ($properties) { $properties.BaselineId } else { $null }
    registry_current_branch = if ($properties) { $properties.CurrentBranch } else { $null }
    registry_branch_guid = if ($properties) { $properties.BranchGuid } else { $null }
    registry_clone_target_guid = if ($properties) { $properties.CloneTargetGuid } else { $null }
} | ConvertTo-Json -Compress
