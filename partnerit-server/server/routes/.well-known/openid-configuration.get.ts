import { oauthProviderOpenIdConfigMetadata } from '@better-auth/oauth-provider'

export default defineEventHandler(async (event) => oauthProviderOpenIdConfigMetadata((await getApp()).auth)(toWebRequest(event)))
