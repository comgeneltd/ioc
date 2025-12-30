# FalconIOC.ps1
# Script to upload Hash IOCs to CrowdStrike Falcon, maintain an index, and clean up removed hashes

# Parameters
param (
    [Parameter(Mandatory=$false)]
    [string]$HashFile,
    
    [Parameter(Mandatory=$false)]
    [ValidateSet("block", "block, hide detection", "detect only", "allow", "no action")]
    [string]$DefaultAction = "block",
    
    [Parameter(Mandatory=$false)]
    [ValidateSet("critical", "high", "medium", "low", "informational")]
    [string]$DefaultSeverity = "critical",
    
    [Parameter(Mandatory=$false)]
    [string]$Description = "Malicious hash indicator",
    
    [Parameter(Mandatory=$false)]
    [switch]$RebuildIndexOnly
)

# Configuration variables - using absolute paths to avoid path issues
$SCRIPT_DIR = "C:\temp"

$HASH_INDEX_PATH = Join-Path -Path $SCRIPT_DIR -ChildPath "HASHindex.json"
$REPORT_DIRECTORY = Join-Path -Path $SCRIPT_DIR -ChildPath "Reports"

# Define email parameters
$EmailFrom = "crowdstrike@yourdomain.com"
$EmailTo = "security@yourdomain.com"
$EmailSubject = "CrowdStrike Hash IOC Import Summary"
$SMTPServer = "smtp.host.local"  # or IP address
$SMTPPort = 25  # Default SMTP port, change if needed (465 for SSL, 587 for TLS)
$SMTPUsername = ""  # Leave empty if authentication not required
$SMTPPassword = ""  # Leave empty if authentication not required
$UseSSL = $false  # Set to $true if SMTP requires SSL/TLS

Write-Host "Using index file: $HASH_INDEX_PATH" -ForegroundColor Cyan
Write-Host "Using report directory: $REPORT_DIRECTORY" -ForegroundColor Cyan

# Ensure report directory exists
if (-not (Test-Path -Path $REPORT_DIRECTORY)) {
    New-Item -ItemType Directory -Path $REPORT_DIRECTORY -Force | Out-Null
    Write-Host "Created report directory: $REPORT_DIRECTORY" -ForegroundColor Green
}

# Generate report paths - CSV format
$ReportPath = Join-Path -Path $REPORT_DIRECTORY -ChildPath "Hash_IOCs_Added_$(Get-Date -Format 'yyyyMMdd_HHmmss').csv"
$FailReportPath = Join-Path -Path $REPORT_DIRECTORY -ChildPath "Hash_IOCs_Failed_$(Get-Date -Format 'yyyyMMdd_HHmmss').csv"
$RemovedReportPath = Join-Path -Path $REPORT_DIRECTORY -ChildPath "Hash_IOCs_Removed_$(Get-Date -Format 'yyyyMMdd_HHmmss').csv"

# Import required modules
try {
    Import-Module Microsoft.PowerShell.SecretManagement -ErrorAction Stop
    Import-Module Microsoft.PowerShell.SecretStore -ErrorAction Stop
} catch {
    Write-Error "Failed to import required modules: $_. Please install them using: Install-Module -Name <ModuleName> -Scope CurrentUser"
    exit 1
}

#region Credential Functions

# Function to get CrowdStrike Falcon API credentials
function Get-FalconCredentials {
    $vaultName = "FalconSecrets"
    
    # Check if vault exists
    $vault = Get-SecretVault -Name $vaultName -ErrorAction SilentlyContinue
    if (-not $vault) {
        Write-Error "Falcon Secrets vault '$vaultName' not found. Please run Credentials.ps1 first."
        return $null
    }
    
    # Get credentials from vault
    try {
        $clientId = Get-Secret -Name "FalconClientId" -Vault $vaultName -AsPlainText
        $clientSecret = Get-Secret -Name "FalconClientSecret" -Vault $vaultName -AsPlainText
        $cloud = Get-Secret -Name "FalconCloud" -Vault $vaultName -AsPlainText
        
        # Validate credentials
        if ([string]::IsNullOrWhiteSpace($clientId)) {
            Write-Error "Client ID not found in vault. Please run Credentials.ps1."
            return $null
        }
        
        if ([string]::IsNullOrWhiteSpace($clientSecret)) {
            Write-Error "Client Secret not found in vault. Please run Credentials.ps1."
            return $null
        }
        
        if ([string]::IsNullOrWhiteSpace($cloud)) {
            $cloud = "us-2"  # Default if not specified
            Write-Warning "Cloud region not found in vault, defaulting to us-2."
        }
        
        # Return credentials as hashtable
        return @{
            ClientId = $clientId
            ClientSecret = $clientSecret
            Cloud = $cloud
        }
    }
    catch {
        Write-Error "Failed to retrieve Falcon credentials: $_"
        return $null
    }
}

#endregion

#region Index Management Functions

# Function to initialize an empty index file if it doesn't exist
function Initialize-HashIndex {
    if (-not (Test-Path -Path $HASH_INDEX_PATH)) {
        try {
            # Create empty index structure
            $index = @{
                Hashes = @()
                LastUpdated = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
            }
            
            # Create the directory if it doesn't exist
            $indexDir = Split-Path -Path $HASH_INDEX_PATH -Parent
            if (-not (Test-Path -Path $indexDir)) {
                New-Item -ItemType Directory -Path $indexDir -Force | Out-Null
            }
            
            # Write the empty index to file
            $index | ConvertTo-Json -Depth 5 | Out-File -FilePath $HASH_INDEX_PATH -Encoding utf8 -Force
            
            Write-Host "Created new empty index file: $HASH_INDEX_PATH" -ForegroundColor Green
            
            # Verify file was created
            if (Test-Path -Path $HASH_INDEX_PATH) {
                $fileInfo = Get-Item -Path $HASH_INDEX_PATH
                Write-Host "- Index file size: $($fileInfo.Length) bytes" -ForegroundColor Green
            } else {
                Write-Error "Failed to create index file!"
            }
            
            return $index
        }
        catch {
            Write-Error "Failed to initialize hash index: $_"
            
            # Last resort - try to create a minimal JSON file
            try {
                '{"Hashes":[],"LastUpdated":""}' | Out-File -FilePath $HASH_INDEX_PATH -Encoding utf8 -Force
                Write-Host "Created minimal index file as fallback." -ForegroundColor Yellow
                
                return @{
                    Hashes = @()
                    LastUpdated = ""
                }
            }
            catch {
                Write-Error "Failed to create minimal index file: $_"
                return @{
                    Hashes = @()
                    LastUpdated = ""
                }
            }
        }
    }
    
    return $null  # File already exists
}

# Function to read the current index
function Read-HashIndex {
    # First, initialize the index if it doesn't exist
    $newIndex = Initialize-HashIndex
    if ($newIndex) {
        return $newIndex
    }
    
    # Read existing index
    if (Test-Path -Path $HASH_INDEX_PATH) {
        try {
            $fileContent = Get-Content -Path $HASH_INDEX_PATH -Raw -ErrorAction Stop
            
            # Check if file is empty or whitespace only
            if ([string]::IsNullOrWhiteSpace($fileContent)) {
                Write-Warning "Index file exists but is empty. Creating new empty index."
                
                # Create empty index structure
                $index = @{
                    Hashes = @()
                    LastUpdated = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
                }
                
                # Save it
                $index | ConvertTo-Json -Depth 5 | Out-File -FilePath $HASH_INDEX_PATH -Encoding utf8 -Force
                
                return $index
            }
            
            # Parse JSON
            $index = $fileContent | ConvertFrom-Json
            
            # Check if required fields exist
            if (-not (Get-Member -InputObject $index -Name "Hashes" -MemberType Properties)) {
                Write-Warning "Index file is missing required 'Hashes' property. Creating new index."
                
                # Create proper index structure
                $index = @{
                    Hashes = @()
                    LastUpdated = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
                }
                
                # Save it
                $index | ConvertTo-Json -Depth 5 | Out-File -FilePath $HASH_INDEX_PATH -Encoding utf8 -Force
            }
            else {
                Write-Host "Successfully read hash index with $($index.Hashes.Count) entries." -ForegroundColor Green
            }
            
            return $index
        }
        catch {
            Write-Warning "Failed to read hash index: $_"
            
            # Try to back up corrupt file
            try {
                $backupPath = "$HASH_INDEX_PATH.backup"
                Copy-Item -Path $HASH_INDEX_PATH -Destination $backupPath -Force
                Write-Host "Backed up potentially corrupt index to $backupPath" -ForegroundColor Yellow
            }
            catch {
                Write-Warning "Failed to back up index file: $_"
            }
            
            # Create new empty index
            $index = @{
                Hashes = @()
                LastUpdated = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
            }
            
            # Save it
            $index | ConvertTo-Json -Depth 5 | Out-File -FilePath $HASH_INDEX_PATH -Encoding utf8 -Force
            
            Write-Host "Created new empty index." -ForegroundColor Yellow
            return $index
        }
    }
    else {
        Write-Warning "Index file not found. This should not happen as Initialize-HashIndex should have created it."
        
        # Create empty index structure as a fallback
        $index = @{
            Hashes = @()
            LastUpdated = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
        }
        
        # Save it
        $index | ConvertTo-Json -Depth 5 | Out-File -FilePath $HASH_INDEX_PATH -Encoding utf8 -Force
        
        Write-Host "Created new empty index as fallback." -ForegroundColor Yellow
        return $index
    }
}

# Function to update the hash index
function Update-HashIndex {
    param (
        [array]$Hashes
    )
    
    try {
        # Read current index or create a new one if it doesn't exist
        $index = Read-HashIndex
        
        # Create a hashtable for efficient lookup
        $existingHashMap = @{}
        foreach ($hash in $index.Hashes) {
            if ($hash.Hash) {
                $existingHashMap[$hash.Hash.ToLower()] = $hash
            }
        }
        
        # Count updates
        $addedCount = 0
        $updatedCount = 0
        
        # Add new hashes to index
        foreach ($hash in $Hashes) {
            if (-not $hash.Hash) {
                Write-Warning "Skipping hash with no value"
                continue
            }
            
            $lowerHash = $hash.Hash.ToLower()
            
            if (-not $existingHashMap.ContainsKey($lowerHash)) {
                $index.Hashes += $hash
                $addedCount++
            }
            else {
                # Update existing hash info if different
                $existingHash = $existingHashMap[$lowerHash]
                $existingHash.Action = $hash.Action
                $existingHash.Description = $hash.Description
                $existingHash.DateAdded = $hash.DateAdded
                $existingHash.ID = $hash.ID
                $updatedCount++
            }
        }
        
        # Update last updated timestamp
        $index.LastUpdated = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
        
        # Save the updated index
        $json = ConvertTo-Json -InputObject $index -Depth 5
        
        # Ensure the parent directory exists
        $indexDir = Split-Path -Path $HASH_INDEX_PATH -Parent
        if (-not (Test-Path -Path $indexDir)) {
            New-Item -ItemType Directory -Path $indexDir -Force | Out-Null
        }
        
        # Write to temp file first
        $tempFile = "$HASH_INDEX_PATH.temp"
        $json | Out-File -FilePath $tempFile -Encoding utf8 -Force
        
        # Verify temp file was created and has content
        if (Test-Path -Path $tempFile) {
            $tempFileInfo = Get-Item -Path $tempFile
            if ($tempFileInfo.Length -gt 0) {
                # Move temp file to final destination
                Move-Item -Path $tempFile -Destination $HASH_INDEX_PATH -Force
                
                Write-Host "Hash index updated successfully: $HASH_INDEX_PATH" -ForegroundColor Green
                Write-Host "- Added: $addedCount hashes" -ForegroundColor Green
                Write-Host "- Updated: $updatedCount hashes" -ForegroundColor Green
                
                # Double-check that file was created
                if (Test-Path -Path $HASH_INDEX_PATH) {
                    $fileInfo = Get-Item -Path $HASH_INDEX_PATH
                    Write-Host "- Index file size: $($fileInfo.Length) bytes" -ForegroundColor Green
                } else {
                    Write-Error "Index file was not created successfully!"
                }
            }
            else {
                Write-Error "Temp index file was created but is empty. Index update failed."
            }
        }
        else {
            Write-Error "Failed to create temp index file. Index update failed."
        }
    }
    catch {
        Write-Error "Failed to update hash index: $_"
        
        # Try direct file write as last resort
        try {
            $json = ConvertTo-Json -InputObject $index -Depth 5
            [System.IO.File]::WriteAllText($HASH_INDEX_PATH, $json, [System.Text.Encoding]::UTF8)
            Write-Host "Hash index updated using direct file write." -ForegroundColor Yellow
        }
        catch {
            Write-Error "Failed to update hash index using direct file write: $_"
        }
    }
}

# Function to rebuild the index from Crowdstrike API
function Rebuild-HashIndexFromAPI {
    param (
        [string]$Cloud
    )
    
    try {
        # First, ensure the index file is initialized
        Initialize-HashIndex
        
        # Get all custom IOCs from the API
        Write-Host "Retrieving hash IOCs from CrowdStrike..." -ForegroundColor Cyan
        $uri = "https://api.$Cloud.crowdstrike.com/iocs/queries/indicators/v1?types=hash&limit=1000"
        $response = Invoke-FalconRestMethod -Uri $uri -Method GET -Cloud $Cloud
        
        if (-not $response.resources -or $response.resources.Count -eq 0) {
            Write-Host "No hash IOCs found in CrowdStrike." -ForegroundColor Yellow
            
            # Create empty index
            $index = @{
                Hashes = @()
                LastUpdated = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
            }
            
            # Save the index
            $index | ConvertTo-Json -Depth 5 | Out-File -FilePath $HASH_INDEX_PATH -Encoding utf8 -Force
            Write-Host "Created empty hash index." -ForegroundColor Green
            return $true
        }
        
        $iocIds = $response.resources
        $allIOCs = @()
        $batchSize = 100
        
        # Process IOCs in batches
        Write-Host "Found $($iocIds.Count) IOCs. Retrieving details in batches..." -ForegroundColor Cyan
        for ($i = 0; $i -lt $iocIds.Count; $i += $batchSize) {
            $batch = $iocIds[$i..([Math]::Min($i + $batchSize - 1, $iocIds.Count - 1))]
            $batchIds = $batch -join "&ids="
            
            $detailUri = "https://api.$Cloud.crowdstrike.com/iocs/entities/indicators/v1?ids=$batchIds"
            $detailResponse = Invoke-FalconRestMethod -Uri $detailUri -Method GET -Cloud $Cloud
            
            if ($detailResponse.resources) {
                foreach ($ioc in $detailResponse.resources) {
                    # Only include hash IOCs
                    if ($ioc.type -in @("md5", "sha256")) {
                        $allIOCs += [PSCustomObject]@{
                            Hash = $ioc.value
                            Type = $ioc.type
                            Action = $ioc.action
                            Severity = $ioc.severity
                            Description = $ioc.description
                            DateAdded = $ioc.created_on
                            ID = $ioc.id
                        }
                    }
                }
            }
            
            Write-Host "Processed batch $($i / $batchSize + 1) of $(($iocIds.Count / $batchSize) + 1)..." -ForegroundColor Cyan
        }
        
        # Create a new index structure
        $index = @{
            Hashes = $allIOCs
            LastUpdated = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
        }
        
        # Save the index using temp file approach
        $tempFile = "$HASH_INDEX_PATH.temp"
        $index | ConvertTo-Json -Depth 5 | Out-File -FilePath $tempFile -Encoding utf8 -Force
        
        if (Test-Path -Path $tempFile) {
            $tempFileInfo = Get-Item -Path $tempFile
            if ($tempFileInfo.Length -gt 0) {
                Move-Item -Path $tempFile -Destination $HASH_INDEX_PATH -Force
                Write-Host "Successfully rebuilt hash index from API. Total IOCs: $($allIOCs.Count)" -ForegroundColor Green
                
                # Verify file was created
                if (Test-Path -Path $HASH_INDEX_PATH) {
                    $fileInfo = Get-Item -Path $HASH_INDEX_PATH
                    Write-Host "- Index file size: $($fileInfo.Length) bytes" -ForegroundColor Green
                } else {
                    Write-Warning "Index file was not created successfully!"
                }
            }
            else {
                Write-Error "Temp index file was created but is empty. Index rebuild failed."
                
                # Try direct write as last resort
                $index | ConvertTo-Json -Depth 5 | Out-File -FilePath $HASH_INDEX_PATH -Encoding utf8 -Force
            }
        }
        else {
            Write-Error "Failed to create temp index file. Trying direct write."
            
            # Try direct write as last resort
            $index | ConvertTo-Json -Depth 5 | Out-File -FilePath $HASH_INDEX_PATH -Encoding utf8 -Force
        }
        
        return $true
    }
    catch {
        Write-Error "Failed to rebuild hash index from API: $_"
        return $false
    }
}

# Function to clean up hashes that are no longer in the input file
function Remove-MissingHashes {
    param (
        [string[]]$InputHashes,
        [string]$Cloud
    )
    
    try {
        # Read the index
        $index = Read-HashIndex
        
        if ($index.Hashes.Count -eq 0) {
            Write-Host "No hashes in index to compare." -ForegroundColor Yellow
            return $true
        }
        
        # Convert input hashes to lowercase for comparison
        $inputHashesLower = $InputHashes | ForEach-Object { $_.ToLower() }
        
        # Find hashes in index that aren't in the input
        $hashesToRemove = @()
        foreach ($hash in $index.Hashes) {
            if ($hash.Hash) {
                $lowerHash = $hash.Hash.ToLower()
                if ($lowerHash -notIn $inputHashesLower) {
                    $hashesToRemove += $hash
                }
            }
        }
        
        if ($hashesToRemove.Count -eq 0) {
            Write-Host "No hashes to remove from CrowdStrike." -ForegroundColor Green
            return $true
        }
        
        Write-Host "Found $($hashesToRemove.Count) hashes to remove from CrowdStrike." -ForegroundColor Yellow
        
        # Remove hashes from CrowdStrike
        $removedCount = 0
        $failedCount = 0
        $removedHashes = @()
        
        foreach ($hash in $hashesToRemove) {
            $iocId = $hash.ID
            
            if (-not $iocId) {
                Write-Warning "No ID available for hash: $($hash.Hash). Skipping removal."
                continue
            }
            
            try {
                $uri = "https://api.$Cloud.crowdstrike.com/iocs/entities/indicators/v1?ids=$iocId"
                $response = Invoke-FalconRestMethod -Uri $uri -Method DELETE -Cloud $Cloud
                
                if ($response.errors -and $response.errors.Count -gt 0) {
                    Write-Warning "Failed to remove hash: $($hash.Hash) - $($response.errors[0].message)"
                    $failedCount++
                }
                else {
                    Write-Host "Successfully removed hash: $($hash.Hash)" -ForegroundColor Green
                    $removedCount++
                    
                    # Add to removed hashes report
                    $removedHashes += [PSCustomObject]@{
                        Hash = $hash.Hash
                        Type = $hash.Type
                        Description = $hash.Description
                        DateRemoved = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
                    }
                }
            }
            catch {
                Write-Warning "Failed to remove hash: $($hash.Hash) - $_"
                $failedCount++
            }
        }
        
        # Remove from index
        $index.Hashes = $index.Hashes | Where-Object { 
            if (-not $_.Hash) { return $false }
            return $_.Hash.ToLower() -in $inputHashesLower 
        }
        
        # Update the index
        $index.LastUpdated = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
        $index | ConvertTo-Json -Depth 5 | Out-File -FilePath $HASH_INDEX_PATH -Encoding utf8 -Force
        
        # Create CSV report of removed hashes
        if ($removedHashes.Count -gt 0) {
            $removedHashes | Export-Csv -Path $RemovedReportPath -NoTypeInformation -Encoding UTF8
            Write-Host "Report of removed hash IOCs exported to: $RemovedReportPath" -ForegroundColor Yellow
        }
        
        Write-Host "Hash removal summary:" -ForegroundColor Cyan
        Write-Host "- Total hashes to remove: $($hashesToRemove.Count)" -ForegroundColor White
        Write-Host "- Successfully removed: $removedCount" -ForegroundColor Green
        Write-Host "- Failed to remove: $failedCount" -ForegroundColor $(if($failedCount -gt 0) { "Red" } else { "White" })
        
        return $true
    }
    catch {
        Write-Error "Failed to clean up missing hashes: $_"
        return $false
    }
}

# Check if a hash exists in the index
function Test-HashExistsInIndex {
    param (
        [string]$Hash,
        [PSObject]$Index
    )
    
    $lowerHash = $Hash.ToLower()
    foreach ($indexHash in $Index.Hashes) {
        if ($indexHash.Hash -and $indexHash.Hash.ToLower() -eq $lowerHash) {
            return $true
        }
    }
    
    return $false
}

#endregion

#region Hash Processing Functions

# Determine hash type based on length
function Get-HashType {
    param (
        [string]$HashValue
    )
    
    switch ($HashValue.Length) {
        32 { return "md5" }
        40 { 
            Write-Warning "SHA1 hash type is not supported by CrowdStrike Falcon: $HashValue" 
            return "sha1"
        }
        64 { return "sha256" }
        default { 
            Write-Warning "Unknown hash type: $HashValue (length: $($HashValue.Length))" 
            return "unknown"
        }
    }
}

# Map CSV action to API action
function Map-IOCAction {
    param (
        [string]$CSVAction
    )
    
    switch ($CSVAction.ToLower()) {
        "block" { return "prevent" }
        "block, hide detection" { return "preventsilent" }
        "detect only" { return "detect" }
        "allow" { return "allow" }
        "no action" { return "none" }
        default { return "detect" } # Default to detect if invalid
    }
}

# Read hash file (simple text file with one hash per line)
function Read-HashFile {
    param (
        [string]$FilePath
    )
    
    if (-not (Test-Path $FilePath)) {
        Write-Error "Hash file not found: $FilePath"
        return $null
    }
    
    try {
        # Read all lines and remove empty lines
        $hashes = Get-Content -Path $FilePath | Where-Object { $_ -match '\S' } | ForEach-Object { $_.Trim() }
        
        if ($hashes.Count -eq 0) {
            Write-Error "Hash file is empty."
            return $null
        }
        
        return $hashes
    }
    catch {
        Write-Error "Failed to read hash file: $_"
        return $null
    }
}

# Function to send API request with token refresh on 401
function Invoke-FalconRestMethod {
    param(
        [string]$Uri,
        [string]$Method,
        [object]$Body,
        [string]$ContentType = "application/json",
        [int]$RetryCount = 0,
        [string]$Cloud
    )
    
    try {
        $response = Invoke-RestMethod -Uri $Uri -Method $Method -Headers $Script:Falcon_Headers -Body $Body -ContentType $ContentType
        return $response
    }
    catch {
        $statusCode = $null
        try {
            $statusCode = $_.Exception.Response.StatusCode.value__
        } catch {}
        
        # If unauthorized (401) and retry count is less than 3, refresh token and retry
        if ($statusCode -eq 401 -and $RetryCount -lt 3) {
            Write-Host "Access token expired. Refreshing..." -ForegroundColor Yellow
            
            # Access API credentials
            $credentials = Get-FalconCredentials
            if (-not $credentials) {
                throw "Failed to retrieve Falcon API credentials for token refresh"
            }
            
            # Get a new token
            try {
                # Create encoded credentials and authorization header
                $base64AuthInfo = [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes(("{0}:{1}" -f $credentials.ClientId, $credentials.ClientSecret)))
                $headers = @{
                    "Authorization" = "Basic $base64AuthInfo"
                    "Content-Type" = "application/x-www-form-urlencoded"
                }
                
                # Request token
                $tokenResponse = Invoke-RestMethod -Uri "https://api.$Cloud.crowdstrike.com/oauth2/token" -Method POST -Headers $headers -Body "grant_type=client_credentials"
                
                if ($tokenResponse -and $tokenResponse.access_token) {
                    $newToken = $tokenResponse.access_token
                    
                    # Update global headers
                    $session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
                    $session.Headers.Add("Authorization", "Bearer $newToken")
                    Set-Variable -Name "Falcon_Headers" -Value $session.Headers -Scope Script -Force
                    
                    Write-Host "Successfully refreshed token." -ForegroundColor Green
                    
                    # Retry the request with new token
                    return Invoke-FalconRestMethod -Uri $Uri -Method $Method -Body $Body -ContentType $ContentType -RetryCount ($RetryCount + 1) -Cloud $Cloud
                }
                else {
                    throw "No access token in response during refresh"
                }
            }
            catch {
                throw "Failed to refresh token: $_"
            }
        }
        
        # Re-throw the original exception
        throw $_
    }
}

#endregion

#region Email Functions

# Function to send HTML email summary
function Send-EmailSummary {
    param (
        [int]$Total,
        [int]$AlreadyInIndexCount,
        [int]$SuccessCount,
        [int]$DuplicateCount,
        [int]$SkippedCount,
        [int]$FailCount
    )
    
    try {
        # Build HTML email body
        $htmlBody = @"
<!DOCTYPE html>
<html>
<head>
    <style>
        body { font-family: Arial, sans-serif; }
        .summary { background-color: #f0f0f0; padding: 20px; border-radius: 5px; }
        .summary h2 { color: #0078d4; }
        .summary p { margin: 5px 0; }
        .success { color: #28a745; }
        .warning { color: #ffc107; }
        .error { color: #dc3545; }
    </style>
</head>
<body>
    <div class="summary">
        <h2>Hash IOC Import Summary</h2>
        <p><strong>Total IOCs processed:</strong> $Total</p>
        <p class="warning"><strong>Already in index (skipped):</strong> $AlreadyInIndexCount</p>
        <p class="success"><strong>Successfully added:</strong> $SuccessCount</p>
        <p class="warning"><strong>Duplicates (already exist in CrowdStrike):</strong> $DuplicateCount</p>
        <p class="warning"><strong>Skipped (unsupported hash types):</strong> $SkippedCount</p>
        <p class="error"><strong>Failed to add (API errors):</strong> $FailCount</p>
        <p><strong>Total not added:</strong> $($AlreadyInIndexCount + $SkippedCount + $FailCount + $DuplicateCount)</p>
    </div>
</body>
</html>
"@

        # Prepare email parameters
        $emailParams = @{
            From = $EmailFrom
            To = $EmailTo
            Subject = $EmailSubject
            Body = $htmlBody
            BodyAsHtml = $true
            SmtpServer = $SMTPServer
            Port = $SMTPPort
        }
        
        # Add authentication if credentials are provided
        if (-not [string]::IsNullOrWhiteSpace($SMTPUsername) -and -not [string]::IsNullOrWhiteSpace($SMTPPassword)) {
            $securePassword = ConvertTo-SecureString $SMTPPassword -AsPlainText -Force
            $credential = New-Object System.Management.Automation.PSCredential ($SMTPUsername, $securePassword)
            $emailParams.Add("Credential", $credential)
        }
        
        # Add SSL if specified
        if ($UseSSL) {
            $emailParams.Add("UseSsl", $true)
        }
        
        # Send email
        Send-MailMessage @emailParams
        
        Write-Host "Summary email sent successfully to $EmailTo" -ForegroundColor Green
    }
    catch {
        Write-Warning "Failed to send email summary: $_"
    }
}

#endregion
