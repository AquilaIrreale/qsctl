// qsctl: interact with Quick Share devices from the command line
// Copyright (C) 2026 Simone Cimarelli
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

fn main() -> std::io::Result<()> {
    prost_build::Config::new()
        .include_file("protos.rs")
        .compile_protos(
            &[
                "third_party/nearby/connections/implementation/proto/offline_wire_formats.proto",
                "third_party/nearby/sharing/proto/wire_format.proto",
            ],
            &["third_party/nearby"],
        )
}
