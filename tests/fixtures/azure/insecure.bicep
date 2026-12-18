// Insecure Azure Bicep fixture for TMAC testing
param storageAccountName string = 'insecurestorage'
param location string = resourceGroup().location

// TMAC-AZ-STG-001: supportsHttpsTrafficOnly false
// TMAC-AZ-STG-003: allowBlobPublicAccess true
// TMAC-AZ-STG-004: networkAcls.defaultAction Allow
resource insecureStorage 'Microsoft.Storage/storageAccounts@2021-02-01' = {
  name: storageAccountName
  location: location
  sku: {
    name: 'Standard_LRS'
  }
  kind: 'StorageV2'
  properties: {
    supportsHttpsTrafficOnly: false
    minimumTlsVersion: 'TLS1_0'
    allowBlobPublicAccess: true
    networkAcls: {
      defaultAction: 'Allow'
    }
  }
}

// TMAC-AZ-KV-001: enableSoftDelete false
// TMAC-AZ-KV-002: enablePurgeProtection false
resource insecureKeyVault 'Microsoft.KeyVault/vaults@2021-11-01-preview' = {
  name: 'insecure-kv'
  location: location
  properties: {
    tenantId: tenant().tenantId
    sku: {
      family: 'A'
      name: 'standard'
    }
    enableSoftDelete: false
    enablePurgeProtection: false
    publicNetworkAccess: 'Enabled'
    networkAcls: {
      defaultAction: 'Allow'
    }
  }
}

// TMAC-AZ-APP-002: httpsOnly false
// TMAC-AZ-APP-004: remoteDebuggingEnabled true
resource insecureApp 'Microsoft.Web/sites@2021-03-01' = {
  name: 'insecure-app'
  location: location
  kind: 'app'
  properties: {
    httpsOnly: false
    siteConfig: {
      minTlsVersion: '1.0'
      remoteDebuggingEnabled: true
    }
  }
}
