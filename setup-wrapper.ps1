$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
$base = 'https://raw.githubusercontent.com/gradle/gradle/v8.13.0'
$files = @('gradle/wrapper/gradle-wrapper.jar','gradlew','gradlew.bat')
foreach ($f in $files) {
  if (!(Test-Path $f)) { Invoke-WebRequest -UseBasicParsing -Uri "$base/$f" -OutFile $f }
}
Write-Host 'Gradle wrapper installed.'
