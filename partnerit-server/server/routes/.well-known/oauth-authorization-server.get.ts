import { oauthProviderAuthServerMetadata } from '@better-auth/oauth-provider'

export default defineEventHandler(async (event) => oauthProviderAuthServerMetadata((await getApp()).auth)(toWebRequest(event)))
