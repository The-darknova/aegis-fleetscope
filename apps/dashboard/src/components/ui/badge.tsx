import * as React from "react";
import { cva, type VariantProps } from "class-variance-authority";
import { cn } from "@/lib/utils";

const badgeVariants = cva(
  "inline-flex items-center rounded-md border px-2 py-0.5 text-xs font-semibold transition-colors",
  {
    variants: {
      variant: {
        default:
          "border-transparent bg-[var(--primary)] text-[var(--primary-foreground)]",
        secondary:
          "border-[var(--border)] bg-[var(--surface-elevated)] text-[var(--foreground)]",
        success:
          "border-emerald-600/30 bg-emerald-500/15 text-emerald-700 dark:text-emerald-300",
        warning:
          "border-amber-600/30 bg-amber-500/15 text-amber-800 dark:text-amber-300",
        destructive:
          "border-red-600/30 bg-red-500/15 text-red-700 dark:text-red-300",
        outline:
          "border-[var(--border)] text-[var(--foreground)]",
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
