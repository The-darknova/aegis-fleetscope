import * as React from "react";
import { cva, type VariantProps } from "class-variance-authority";
import { cn } from "@/lib/utils";

const badgeVariants = cva(
  "inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium whitespace-nowrap transition-colors",
  {
    variants: {
      variant: {
        default:
          "border-transparent bg-[var(--primary)] text-[var(--primary-foreground)]",
        secondary:
          "border-[var(--border)] bg-[var(--surface-elevated)] text-[var(--muted)]",
        success:
          "border-[var(--success-border)] bg-[var(--success-soft)] text-[var(--success-text)]",
        warning:
          "border-[var(--warning-border)] bg-[var(--warning-soft)] text-[var(--warning-text)]",
        destructive:
          "border-[var(--destructive-border)] bg-[var(--destructive-soft)] text-[var(--destructive-text)]",
        ember:
          "border-[var(--ember-border)] bg-[var(--ember-soft)] text-[var(--ember-text)]",
        info:
          "border-[var(--info-border)] bg-[var(--info-soft)] text-[var(--info-text)]",
        mono:
          "border-[var(--border)] bg-[var(--surface-elevated)] text-[var(--foreground)] font-mono tabular-nums text-[11px]",
        outline:
          "border-[var(--border)] bg-transparent text-[var(--foreground)]",
      },
    },
    defaultVariants: {
      variant: "default",
    },
  },
);

export interface BadgeProps
  extends React.HTMLAttributes<HTMLSpanElement>,
    VariantProps<typeof badgeVariants> {}

export function Badge({ className, variant, ...props }: BadgeProps) {
  return (
    <span className={cn(badgeVariants({ variant }), className)} {...props} />
  );
}

export { badgeVariants };
