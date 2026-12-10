param(
  [string]$Html = '\\wsl.localhost\Ubuntu\tmp\dash.html',
  [string]$Hash = '',
  [string]$Name = 'print',
  [string]$Dest = '\\wsl.localhost\Ubuntu\home\bhas\work\csowas-manage-infra\tools\secrets\k8s-secret-impact\tests\_shots'
)
$edge = 'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe'
$Out = "$env:TEMP\dash"
New-Item -ItemType Directory -Force -Path $Out | Out-Null
Copy-Item $Html "$Out\dash.html" -Force
$url = "file:///" + ("$Out\dash.html" -replace '\\','/') + $Hash
$pdf = "$Out\$Name.pdf"
Remove-Item $pdf -ErrorAction SilentlyContinue
$a = @('--headless=new','--disable-gpu','--no-first-run',"--user-data-dir=$Out\profile",'--no-pdf-header-footer',"--print-to-pdf=$pdf",'--virtual-time-budget=8000',$url)
$p = Start-Process -FilePath $edge -ArgumentList $a -NoNewWindow -Wait -PassThru -RedirectStandardError "$Out\perr.txt" -RedirectStandardOutput "$Out\pout.txt"
"exit=$($p.ExitCode)"
if (Test-Path $pdf) { Copy-Item $pdf "$Dest\$Name.pdf" -Force; "saved $Name.pdf " + (Get-Item $pdf).Length }
