# SPDX-License-Identifier: MIT OR Apache-2.0
# Parses one PowerShell script without running it and prints, as JSON, its parse errors, the
# commands it calls, the .NET methods it calls and the text of a few calls the tests check.
# Used by tests/scripts.rs.
param([Parameter(Mandatory = $true)] [string] $Path)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$tokens = $null
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tokens, [ref]$errors)

$commands = @($ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.CommandAst] }, $true))
$members = @($ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.InvokeMemberExpressionAst] }, $true))
$functions = @($ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true))

$result = [ordered]@{
    powershell = $PSVersionTable.PSVersion.ToString()
    errors = @(foreach ($e in @($errors)) { "line $($e.Extent.StartLineNumber): $($e.Message)" })
    commands = @(foreach ($command in $commands) {
        $name = $command.GetCommandName()
        if ($null -eq $name) { $name = '<' + $command.CommandElements[0].GetType().Name + '>' }
        [string]$name
    })
    dynamic_calls = @(foreach ($command in $commands) {
        if ($null -eq $command.GetCommandName()) { $command.Extent.Text }
    })
    program_calls = @(foreach ($command in $commands) {
        if ($command.GetCommandName() -eq 'Invoke-Program') { $command.Extent.Text }
    })
    methods = @(foreach ($member in $members) {
        $name = $member.Member.Extent.Text
        if ($member.Static) { '[' + $member.Expression.TypeName.FullName + ']::' + $name } else { '.' + $name }
    })
    functions = @(foreach ($function in $functions) { $function.Name })
}
Write-Output ($result | ConvertTo-Json -Depth 4 -Compress)
