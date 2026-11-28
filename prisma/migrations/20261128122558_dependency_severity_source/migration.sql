/*
  Warnings:

  - Added the required column `severitySource` to the `DependencyFinding` table without a default value. This is not possible if the table is not empty.

*/
-- AlterTable
ALTER TABLE "DependencyFinding" ADD COLUMN     "severitySource" TEXT NOT NULL;
