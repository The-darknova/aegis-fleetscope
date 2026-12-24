import { Badge } from "@/components/ui/badge";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";

export default function HomePage() {
  return (
    <main id="main-content" className="mx-auto max-w-5xl p-6">
      <Card>
        <CardHeader>
          <div className="flex items-center justify-between gap-2">
            <CardTitle>Aegis FleetScope v3.0</CardTitle>
            <Badge variant="success">Console Ready</Badge>
          </div>
          <CardDescription>
            Compliance, vulnerability intelligence, and human-approved signed remediation.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <p className="text-sm text-[var(--muted)]">
            Dashboard scaffold initialized with Next.js 16 App Router, React 19, Tailwind CSS, and accessible UI primitives.
          </p>
        </CardContent>
      </Card>
    </main>
  );
}
