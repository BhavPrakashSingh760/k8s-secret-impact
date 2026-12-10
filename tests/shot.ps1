param(
  [string]$Html = '\\wsl.localhost\Ubuntu\tmp\dash.html',
  [string]$Name = 'light',
  [string]$Hash = '',
  [int]$Width = 1500,
  [int]$Height = 2600,
  [string]$Dest = '\\wsl.localhost\Ubuntu\home\bhas\work\csowas-manage-infra\tools\secrets\k8s-secret-impact\tests\_shots'
)
$edge = 'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe'
$Out = "$env:TEMP\dash"
New-Item -ItemType Directory -Force -Path $Out | Out-Null
New-Item -ItemType Directory -Force -Path $Dest | Out-Null
Copy-Item $Html "$Out\dash.html" -Force
$url = "file:///" + ("$Out\dash.html" -replace '\\','/') + $Hash
$shot = "$Out\shot-$Name.png"
Remove-Item $shot -ErrorAction SilentlyContinue
$a = @('--headless=new','--disable-gpu','--no-first-run',"--user-data-dir=$Out\profile","--window-size=$Width,$Height",'--hide-scrollbars',
       "--screenshot=$shot",'--virtual-time-budget=8000','--enable-logging=stderr','--v=0',$url)
$p = Start-Process -FilePath $edge -ArgumentList $a -NoNewWindow -Wait -PassThru -RedirectStandardError "$Out\err-$Name.txt" -RedirectStandardOutput "$Out\out-$Name.txt"
"exit=$($p.ExitCode)"
if (Test-Path $shot) { Copy-Item $shot "$Dest\$Name.png" -Force; "saved $Name.png" }
Select-String -Path "$Out\err-$Name.txt" -Pattern 'CONSOLE' | Where-Object { $_.Line -notmatch 'chrome-extension' } | Select-Object -First 10 | ForEach-Object { $_.Line.Substring(0, [Math]::Min(300, $_.Line.Length)) }
