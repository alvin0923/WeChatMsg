param([string]$OutputPath = (Join-Path $PSScriptRoot 'WeChatArchive.exe'))

$ErrorActionPreference = 'Stop'
$framework = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319'
$compiler = Join-Path $framework 'csc.exe'
if (-not (Test-Path -LiteralPath $compiler -PathType Leaf)) {
    throw 'The 64-bit .NET Framework compiler was not found.'
}
$shared = @('ArchiveDb.cs', 'ArchiveCatalog.cs', 'ArchiveRichContent.cs') | ForEach-Object {
    Join-Path $PSScriptRoot $_
}
$archiveSources = @('ArchiveExport.cs', 'ArchiveDiscovery.cs', 'ArchiveSnapshot.cs') | ForEach-Object {
    Join-Path $PSScriptRoot $_
}
$guiSource = Join-Path $PSScriptRoot 'ArchiveWindow.cs'
$cliSource = Join-Path $PSScriptRoot 'ArchiveCli.cs'
$mcpSource = Join-Path $PSScriptRoot 'ArchiveMcp.cs'
$manifest = Join-Path $PSScriptRoot 'app.manifest'
$output = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
$mcpOutput = Join-Path (Split-Path -Parent $output) 'WeChatArchiveMcp.exe'
$cliOutput = Join-Path (Split-Path -Parent $output) 'WeChatArchiveCli.exe'
$options = @('/nologo', '/warn:4', '/warnaserror', '/optimize+', '/platform:x64', '/codepage:65001', '/r:System.Web.Extensions.dll', '/r:System.Xml.Linq.dll', "/win32manifest:$manifest")
& $compiler @options /target:winexe "/out:$output" @shared @archiveSources $guiSource
if ($LASTEXITCODE -ne 0) {
    throw "Desktop compilation failed with exit code $LASTEXITCODE."
}
& $compiler @options /target:exe "/out:$mcpOutput" @shared $mcpSource
if ($LASTEXITCODE -ne 0) {
    throw "MCP compilation failed with exit code $LASTEXITCODE."
}
& $compiler @options /target:exe "/out:$cliOutput" @shared @archiveSources $cliSource
if ($LASTEXITCODE -ne 0) {
    throw "CLI compilation failed with exit code $LASTEXITCODE."
}
Write-Output $output
Write-Output $mcpOutput
Write-Output $cliOutput
