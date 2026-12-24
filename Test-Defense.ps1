$ErrorActionPreference = 'Stop'
Push-Location $PSScriptRoot
$project = "coursework-test-$([guid]::NewGuid().ToString('N').Substring(0,8))"
$saved = @{ PG_PORT = $env:PG_PORT; WEB_PORT = $env:WEB_PORT; COURSEWORK_PGDATA = $env:COURSEWORK_PGDATA }
$env:PG_PORT = '25432'
$env:WEB_PORT = '28080'
$env:COURSEWORK_PGDATA = '/var/lib/postgresql/data/pgdata'
try {
    docker compose -p $project --env-file .env.stand up -d --build --wait db web
    if ($LASTEXITCODE -ne 0) {
        docker compose -p $project --env-file .env.stand logs --tail 35 db web
        throw 'Docker Compose could not start the test environment.'
    }
    & ..\.venv\Scripts\python.exe scripts/test_stand.py
    if ($LASTEXITCODE -ne 0) { throw 'Integration tests failed. See artifacts/test-results.txt.' }
} finally {
    # Only remove the volumes belonging to the unique project created above.
    docker compose -p $project --env-file .env.stand down --volumes
    foreach ($name in $saved.Keys) {
        [Environment]::SetEnvironmentVariable($name, $saved[$name], 'Process')
    }
    Pop-Location
}
