// Secure Azure Bicep fixture for TMAC testing (should produce no Critical/High findings)
param storageAccountName string = 'securestorage'
param location string = resourceGroup().location

resource secureStorage 'Microsoft.Storage/storageAccounts@2021-02-01' = {
  name: storageAccountName
  location: location
  sku: {
    name: 'Standard_LRS'
  }
  kind: 'StorageV2'
  properties: {
    supportsHttpsTrafficOnly: true
    minimumTlsVersion: 'TLS1_2'
    allowBlobPublicAccess: false
    allowSharedKeyAccess: false
    networkAcls: {
      defaultAction: 'Deny'
      ipRules: []
      virtualNetworkRules: []
    }
  }
}

resource secureKeyVault 'Microsoft.KeyVault/vaults@2021-11-01-preview' = {
  name: 'secure-kv'
  location: location
  properties: {
    tenantId: tenant().tenantId
    sku: {
      family: 'A'
      name: 'standard'
    }
    enableSoftDelete: true
    enablePurgeProtection: true
    publicNetworkAccess: 'Disabled'
    networkAcls: {
      defaultAction: 'Deny'
    }
  }
}

resource secureApp 'Microsoft.Web/sites@2021-03-01' = {
  name: 'secure-app'
  location: location
  kind: 'app'
  properties: {
    httpsOnly: true
    siteConfig: {
      minTlsVersion: '1.2'
      remoteDebuggingEnabled: false
    }
  }
}
