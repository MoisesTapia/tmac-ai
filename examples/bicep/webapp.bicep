// TMAC test Bicep file — webapp infrastructure for Azure
// Expected findings: STG-001, STG-002, STG-003, STG-004, KV-001, KV-002,
//                    APP-002, APP-004, AKS-001, AKS-004, AKS-005, SQL-001

@description('Environment name')
param environment string = 'staging'

@description('Location for all resources')
param location string = resourceGroup().location

// ================================================================
// STORAGE
// ================================================================

// ⚠️ Insecure storage account (STG-001, STG-002, STG-003, STG-004)
resource insecureStorage 'Microsoft.Storage/storageAccounts@2021-02-01' = {
  name: 'webapp${environment}insecure'
  location: location
  sku: { name: 'Standard_LRS' }
  kind: 'StorageV2'
  properties: {
    supportsHttpsTrafficOnly: false          // ⚠️ STG-001
    minimumTlsVersion: 'TLS1_0'             // ⚠️ STG-002
    allowBlobPublicAccess: true              // ⚠️ STG-003
    networkAcls: {
      defaultAction: 'Allow'                // ⚠️ STG-004
    }
  }
}

// ✅ Secure storage account
resource secureStorage 'Microsoft.Storage/storageAccounts@2021-02-01' = {
  name: 'webapp${environment}secure'
  location: location
  sku: { name: 'Standard_LRS' }
  kind: 'StorageV2'
  properties: {
    supportsHttpsTrafficOnly: true
    minimumTlsVersion: 'TLS1_2'
    allowBlobPublicAccess: false
    allowSharedKeyAccess: false
    networkAcls: {
      defaultAction: 'Deny'
    }
  }
}

// ================================================================
// KEY VAULT
// ================================================================

// ⚠️ Insecure Key Vault (KV-001, KV-002, KV-003, KV-004)
resource insecureKeyVault 'Microsoft.KeyVault/vaults@2021-11-01-preview' = {
  name: 'kv-webapp-insecure'
  location: location
  properties: {
    tenantId: tenant().tenantId
    sku: { family: 'A', name: 'standard' }
    enableSoftDelete: false              // ⚠️ KV-001
    enablePurgeProtection: false         // ⚠️ KV-002
    publicNetworkAccess: 'Enabled'       // ⚠️ KV-004
    networkAcls: {
      defaultAction: 'Allow'             // ⚠️ KV-003
    }
  }
}

// ✅ Secure Key Vault
resource secureKeyVault 'Microsoft.KeyVault/vaults@2021-11-01-preview' = {
  name: 'kv-webapp-secure'
  location: location
  properties: {
    tenantId: tenant().tenantId
    sku: { family: 'A', name: 'standard' }
    enableSoftDelete: true
    enablePurgeProtection: true
    publicNetworkAccess: 'Disabled'
    enableRbacAuthorization: true
    networkAcls: {
      defaultAction: 'Deny'
    }
  }
}

// ================================================================
// APP SERVICE
// ================================================================

// ⚠️ Insecure App Service (APP-002, APP-004, APP-005)
resource insecureApp 'Microsoft.Web/sites@2021-03-01' = {
  name: 'webapp-insecure-${environment}'
  location: location
  kind: 'app'
  properties: {
    httpsOnly: false                     // ⚠️ APP-002
    siteConfig: {
      minTlsVersion: '1.0'              // ⚠️ APP-001
      remoteDebuggingEnabled: true       // ⚠️ APP-004
      ftpsState: 'AllAllowed'           // ⚠️ APP-005
    }
  }
}

// ✅ Secure App Service
resource secureApp 'Microsoft.Web/sites@2021-03-01' = {
  name: 'webapp-secure-${environment}'
  location: location
  kind: 'app'
  identity: {
    type: 'SystemAssigned'
  }
  properties: {
    httpsOnly: true
    siteConfig: {
      minTlsVersion: '1.2'
      remoteDebuggingEnabled: false
      ftpsState: 'Disabled'
    }
    clientCertEnabled: true
  }
}

// ================================================================
// AKS
// ================================================================

// ⚠️ Insecure AKS (AKS-001, AKS-003, AKS-004, AKS-005)
resource insecureAks 'Microsoft.ContainerService/managedClusters@2023-01-01' = {
  name: 'aks-webapp-insecure'
  location: location
  properties: {
    dnsPrefix: 'aks-insecure'
    enableRBAC: false                    // ⚠️ AKS-001
    agentPoolProfiles: [{
      name: 'nodepool1'
      count: 2
      vmSize: 'Standard_DS2_v2'
      osType: 'Linux'
      mode: 'System'
    }]
    // Missing: aadProfile (AKS-003)
    // Missing: apiServerAccessProfile with enablePrivateCluster (AKS-004)
    // Missing: networkProfile.networkPolicy (AKS-005)
  }
}

// ✅ Secure AKS
resource secureAks 'Microsoft.ContainerService/managedClusters@2023-01-01' = {
  name: 'aks-webapp-secure'
  location: location
  identity: {
    type: 'SystemAssigned'
  }
  properties: {
    dnsPrefix: 'aks-secure'
    enableRBAC: true
    disableLocalAccounts: true
    aadProfile: {
      managed: true
      enableAzureRBAC: true
      tenantID: tenant().tenantId
    }
    apiServerAccessProfile: {
      enablePrivateCluster: true
    }
    networkProfile: {
      networkPolicy: 'azure'
      networkPlugin: 'azure'
    }
    agentPoolProfiles: [{
      name: 'nodepool1'
      count: 2
      vmSize: 'Standard_DS2_v2'
      osType: 'Linux'
      mode: 'System'
    }]
    securityProfile: {
      defender: {
        securityMonitoring: {
          enabled: true
        }
      }
      workloadIdentity: {
        enabled: true
      }
    }
    autoUpgradeProfile: {
      upgradeChannel: 'patch'
    }
  }
}

// ================================================================
// SQL
// ================================================================

// ⚠️ Insecure SQL Server (SQL-001, SQL-002, SQL-003)
resource insecureSqlServer 'Microsoft.Sql/servers@2021-11-01' = {
  name: 'sql-webapp-insecure'
  location: location
  properties: {
    administratorLogin: 'sa'              // ⚠️ SQL-002
    minimalTlsVersion: '1.0'             // ⚠️ SQL-001
    publicNetworkAccess: 'Enabled'        // ⚠️ SQL-003
  }
}

// ✅ Secure SQL Server
resource secureSqlServer 'Microsoft.Sql/servers@2021-11-01' = {
  name: 'sql-webapp-secure'
  location: location
  properties: {
    administratorLogin: 'sqladmin-webapp'
    minimalTlsVersion: '1.2'
    publicNetworkAccess: 'Disabled'
    azureADOnlyAuthentication: true
  }
}
