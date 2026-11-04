import AddIcon from "@mui/icons-material/Add";
import DeleteIcon from "@mui/icons-material/Delete";
import KeyIcon from "@mui/icons-material/VpnKey";
import Alert from "@mui/material/Alert";
import Button from "@mui/material/Button";
import Card from "@mui/material/Card";
import CardContent from "@mui/material/CardContent";
import Dialog from "@mui/material/Dialog";
import DialogActions from "@mui/material/DialogActions";
import DialogContent from "@mui/material/DialogContent";
import DialogContentText from "@mui/material/DialogContentText";
import DialogTitle from "@mui/material/DialogTitle";
import IconButton from "@mui/material/IconButton";
import Stack from "@mui/material/Stack";
import Table from "@mui/material/Table";
import TableBody from "@mui/material/TableBody";
import TableCell from "@mui/material/TableCell";
import TableHead from "@mui/material/TableHead";
import TableRow from "@mui/material/TableRow";
import TextField from "@mui/material/TextField";
import Tooltip from "@mui/material/Tooltip";
import Typography from "@mui/material/Typography";
import { useMutation, useQuery, useQueryClient, useSuspenseQuery } from "@tanstack/react-query";
import { useState } from "react";
import { api, configQuery, devicesQuery, type Device, type DeviceWithToken } from "../api";

function NewDeviceDialog({
    onClose,
    onCreated,
}: {
    onClose: () => void;
    onCreated: (device: DeviceWithToken) => void;
}) {
    const queryClient = useQueryClient();
    const [name, setName] = useState("");
    const create = useMutation({
        mutationFn: api.createDevice,
        onSuccess: async (device) => {
            await queryClient.invalidateQueries({ queryKey: ["devices"] });
            onCreated(device);
        },
    });

    return (
        <Dialog open onClose={onClose} fullWidth maxWidth="xs">
            <DialogTitle>Add device</DialogTitle>
            <DialogContent>
                <TextField
                    label="Name"
                    placeholder="home-nas"
                    helperText="Used as the username. Letters a-z, digits and -"
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    autoFocus
                    fullWidth
                    sx={{ mt: 1 }}
                />
                {create.isError && (
                    <Alert severity="error" sx={{ mt: 2 }}>
                        {create.error.message}
                    </Alert>
                )}
            </DialogContent>
            <DialogActions>
                <Button onClick={onClose}>Cancel</Button>
                <Button
                    variant="contained"
                    onClick={() => create.mutate(name.trim())}
                    disabled={create.isPending || !name.trim()}
                >
                    Create
                </Button>
            </DialogActions>
        </Dialog>
    );
}

function TokenDialog({ device, onClose }: { device: DeviceWithToken; onClose: () => void }) {
    const { data: config } = useQuery(configQuery);
    const endpoint = `${config?.device_url ?? "https://<device-endpoint>"}/nic/update`;
    const command = (version: 4 | 6) =>
        `curl -${version} -fsS -u ${device.name}:${device.token} ${endpoint}`;
    return (
        <Dialog open onClose={onClose} fullWidth maxWidth="md">
            <DialogTitle>Token for {device.name}</DialogTitle>
            <DialogContent>
                <Alert severity="warning">
                    This token is shown only once. Rotate it if you lose it.
                </Alert>
                <DialogContentText sx={{ mt: 2 }}>
                    Run both commands on the device, for example from a cron job. Each one registers
                    the address its request came from. Use only the one that works if the device has
                    no IPv6.
                </DialogContentText>
                <Typography
                    component="pre"
                    variant="body2"
                    sx={{ fontFamily: "monospace", whiteSpace: "pre-wrap", wordBreak: "break-all" }}
                >
                    {command(4)}
                    {"\n"}
                    {command(6)}
                </Typography>
            </DialogContent>
            <DialogActions>
                <Button onClick={onClose}>Done</Button>
            </DialogActions>
        </Dialog>
    );
}

function DeleteDeviceDialog({ device, onClose }: { device: Device; onClose: () => void }) {
    const queryClient = useQueryClient();
    const remove = useMutation({
        mutationFn: () => api.deleteDevice(device.id),
        onSuccess: async () => {
            await queryClient.invalidateQueries({ queryKey: ["devices"] });
            onClose();
        },
    });

    return (
        <Dialog open onClose={onClose}>
            <DialogTitle>Delete {device.name}?</DialogTitle>
            <DialogContent>
                <DialogContentText>
                    Its token stops working. Records that follow this device must be changed or
                    deleted first.
                </DialogContentText>
                {remove.isError && (
                    <Alert severity="error" sx={{ mt: 1 }}>
                        {remove.error.message}
                    </Alert>
                )}
            </DialogContent>
            <DialogActions>
                <Button onClick={onClose}>Cancel</Button>
                <Button
                    color="error"
                    variant="contained"
                    onClick={() => remove.mutate()}
                    disabled={remove.isPending}
                >
                    Delete
                </Button>
            </DialogActions>
        </Dialog>
    );
}

function RotateDeviceDialog({
    device,
    pending,
    onCancel,
    onConfirm,
}: {
    device: Device;
    pending: boolean;
    onCancel: () => void;
    onConfirm: () => void;
}) {
    return (
        <Dialog open onClose={onCancel}>
            <DialogTitle>Rotate token for {device.name}?</DialogTitle>
            <DialogContent>
                <DialogContentText>
                    The current token stops working at once. Update the device with the new token
                    afterwards, or it can no longer report its address.
                </DialogContentText>
            </DialogContent>
            <DialogActions>
                <Button onClick={onCancel}>Cancel</Button>
                <Button color="warning" variant="contained" onClick={onConfirm} disabled={pending}>
                    Rotate
                </Button>
            </DialogActions>
        </Dialog>
    );
}

export default function DevicesCard() {
    const { data: devices } = useSuspenseQuery(devicesQuery);
    const [adding, setAdding] = useState(false);
    const [token, setToken] = useState<DeviceWithToken | null>(null);
    const [deleting, setDeleting] = useState<Device | null>(null);
    const [rotating, setRotating] = useState<Device | null>(null);
    const queryClient = useQueryClient();
    const rotate = useMutation({
        mutationFn: (id: number) => api.rotateDeviceToken(id),
        onSuccess: async (device) => {
            await queryClient.invalidateQueries({ queryKey: ["devices"] });
            setToken(device);
        },
        onSettled: () => setRotating(null),
    });

    return (
        <Card>
            <CardContent>
                <Stack direction="row" spacing={2} sx={{ alignItems: "center" }}>
                    <Typography variant="h6" sx={{ flexGrow: 1 }}>
                        Devices
                    </Typography>
                    <Button
                        variant="contained"
                        startIcon={<AddIcon />}
                        onClick={() => setAdding(true)}
                    >
                        Add device
                    </Button>
                </Stack>
                <Typography variant="body2" color="text.secondary" sx={{ mt: 1 }}>
                    Devices on other networks report their own public address. Records can then
                    follow a device.
                </Typography>
                {rotate.isError && (
                    <Alert severity="error" sx={{ mt: 1 }}>
                        {rotate.error.message}
                    </Alert>
                )}
                <Table size="small" sx={{ mt: 2 }}>
                    <TableHead>
                        <TableRow>
                            <TableCell>Name</TableCell>
                            <TableCell>IPv4</TableCell>
                            <TableCell>IPv6</TableCell>
                            <TableCell>Last seen</TableCell>
                            <TableCell align="right" />
                        </TableRow>
                    </TableHead>
                    <TableBody>
                        {devices.map((device) => (
                            <TableRow key={device.id} hover>
                                <TableCell>{device.name}</TableCell>
                                <TableCell>{device.ipv4 ?? "-"}</TableCell>
                                <TableCell sx={{ wordBreak: "break-all" }}>
                                    {device.ipv6 ?? "-"}
                                </TableCell>
                                <TableCell>
                                    {device.last_seen_at
                                        ? new Date(device.last_seen_at).toLocaleString()
                                        : "never"}
                                </TableCell>
                                <TableCell align="right">
                                    <Tooltip title="Rotate token">
                                        <IconButton
                                            size="small"
                                            onClick={() => setRotating(device)}
                                        >
                                            <KeyIcon fontSize="small" />
                                        </IconButton>
                                    </Tooltip>
                                    <IconButton size="small" onClick={() => setDeleting(device)}>
                                        <DeleteIcon fontSize="small" />
                                    </IconButton>
                                </TableCell>
                            </TableRow>
                        ))}
                        {devices.length === 0 && (
                            <TableRow>
                                <TableCell colSpan={5}>
                                    <Typography
                                        variant="body2"
                                        color="text.secondary"
                                        sx={{ py: 2 }}
                                    >
                                        No devices yet.
                                    </Typography>
                                </TableCell>
                            </TableRow>
                        )}
                    </TableBody>
                </Table>
            </CardContent>
            {adding && (
                <NewDeviceDialog
                    onClose={() => setAdding(false)}
                    onCreated={(device) => {
                        setAdding(false);
                        setToken(device);
                    }}
                />
            )}
            {rotating && (
                <RotateDeviceDialog
                    device={rotating}
                    pending={rotate.isPending}
                    onCancel={() => setRotating(null)}
                    onConfirm={() => rotate.mutate(rotating.id)}
                />
            )}
            {token && <TokenDialog device={token} onClose={() => setToken(null)} />}
            {deleting && <DeleteDeviceDialog device={deleting} onClose={() => setDeleting(null)} />}
        </Card>
    );
}
