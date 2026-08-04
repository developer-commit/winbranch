$ErrorActionPreference = 'Stop'

$evidence = [ordered]@{
    schema_version = 1
    profile = 'snapshot-test-fail'
    expected_outcome = 'intentional_exception'
    observed_at_utc = [DateTime]::UtcNow.ToString('o')
}

$evidence | ConvertTo-Json -Depth 4
throw 'Intentional snapshot test failure for rollback verification.'
