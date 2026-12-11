import { eq } from 'drizzle-orm'
import type { Db } from './db'
import { userPreference } from '../db/schema'

/** The language a user chose for the server's pages: "pl", "en", or "auto" (follow the browser's Accept-Language). */
export async function readLanguage(db: Db, userId: string): Promise<LanguageChoice> {
  const [row] = await db.select({ language: userPreference.language }).from(userPreference).where(eq(userPreference.userId, userId)).limit(1)
  return row?.language === 'pl' || row?.language === 'en' ? row.language : 'auto'
}

/** Stores the choice. "auto" removes the row, so that a person who never chose and one who chose "auto" look the same. */
export async function writeLanguage(db: Db, userId: string, choice: LanguageChoice): Promise<void> {
  if (choice === 'auto') {
    await db.delete(userPreference).where(eq(userPreference.userId, userId))
    return
  }
  await db
    .insert(userPreference)
    .values({ userId, language: choice })
    .onConflictDoUpdate({ target: userPreference.userId, set: { language: choice, updatedAt: new Date() } })
}
