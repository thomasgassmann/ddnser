import { createFileRoute, redirect } from "@tanstack/react-router";
import { meQuery } from "../api";

export const Route = createFileRoute("/login")({
    beforeLoad: async ({ context }) => {
        if (await context.queryClient.query({ ...meQuery, staleTime: "static" })) {
            throw redirect({ to: "/" });
        }

        // Start the server-side IdP flow rather than navigating within the SPA.
        throw redirect({ href: "/auth/login", reloadDocument: true, replace: true });
    },
});
